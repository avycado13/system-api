use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqlitePool;
use std::{net::SocketAddr, sync::{Arc, Mutex}};
use sysinfo::{Components, Disks, Networks, System, Users};
use tokio::signal;


struct AppState {
 sys: Mutex<System>,
    db: SqlitePool,
    api_key: String,
}
#[derive(Deserialize)]
struct BanIpPayload {
    ip_address: String,
}


#[derive(Serialize)]
struct ApiResponse {
    message: String,
}

#[derive(Serialize)]
struct MemoryResponse {
    total_memory_kb: u64,
    used_memory_kb: u64,
    total_swap_kb: u64,
    used_swap_kb: u64,
}

#[derive(Serialize)]
struct SystemResponse {
    sys_name: String,
    kernel_version: String,
    os_version: String,
    host_name: String,
}

#[derive(Serialize)]
struct CpuResponse {
    cpu_count: usize,
    cpus: Vec<CpuInfo>,
}

#[derive(Serialize)]
struct CpuInfo {
    name: String,
    usage_percent: f32,
    frequency_mhz: u64,
}

#[derive(Serialize)]
struct DiskResponse {
    disks: Vec<DiskInfo>,
}

#[derive(Serialize)]
struct DiskInfo {
    name: String,
    mount_point: String,
    total_bytes: u64,
    available_bytes: u64,
    file_system: String,
}

#[derive(Serialize)]
struct NetworkResponse {
    interfaces: Vec<NetworkInfo>,
}

#[derive(Serialize)]
struct NetworkInfo {
    name: String,
    received_bytes: u64,
    transmitted_bytes: u64,
}

#[derive(Serialize)]
struct UptimeResponse {
    uptime_seconds: u64,
    boot_time: u64,
}

#[derive(Serialize)]
struct ProcessResponse {
    process_count: usize,
    processes: Vec<ProcessInfo>,
}

#[derive(Serialize)]
struct ProcessInfo {
    pid: u32,
    name: String,
    cpu_usage: f32,
    memory_bytes: u64,
    status: String,
}

#[derive(Serialize)]
struct TemperatureResponse {
    components: Vec<ComponentTemp>,
}

#[derive(Serialize)]
struct ComponentTemp {
    label: String,
    temperature_c: Option<f32>,
    max_c: Option<f32>,
    critical_c: Option<f32>,
}

#[derive(Serialize)]
struct LoadResponse {
    one: f64,
    five: f64,
    fifteen: f64,
}

#[derive(Serialize)]
struct SummaryResponse {
    system: SystemResponse,
    memory: MemoryResponse,
    cpu: CpuResponse,
    load: LoadResponse,
    uptime: UptimeResponse,
    disks: Vec<DiskInfo>,
    network: Vec<NetworkInfo>,
}

#[derive(Serialize)]
struct UsersResponse {
    user_count: usize,
    users: Vec<UserInfo>,
}

#[derive(Serialize)]
struct UserInfo {
    name: String,
    groups: Vec<String>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    metric: String,
    range: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
struct MetricSnapshot {
    id: i64,
    metric: String,
    value: f64,
    timestamp: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct AuditLog {
    id: i64,
    action: String,
    ip_address: String,
    timestamp: String,
}




fn check_auth(headers: &HeaderMap, api_key: &str) -> Result<(), (StatusCode, Json<ApiResponse>)> {
    let provided = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if provided != api_key {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiResponse {
                message: "invalid or missing API key".to_string(),
            }),
        ));
    }

    Ok(())
}

async fn logging_middleware(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let ip = addr.ip().to_string();

    let method = request.method().clone();
    let path = request.uri().path().to_string();

    // run handler
    let response = next.run(request).await;

    let status = response.status();

    let action = format!("{method} {path} -> {status}");

    log_action(&state.db, &action, &ip).await;

    response
}

async fn banned_ip_middleware(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let ip = addr.ip().to_string();

    if is_ip_banned(&state.db, &ip).await {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::from("Your IP is banned"))
            .unwrap();
    }

    next.run(request).await
}






async fn is_ip_banned(db: &SqlitePool, ip_address: &str) -> bool {
    let result = sqlx::query_scalar::<_, Option<String>>(
        "SELECT ip_address FROM banned_ips WHERE ip_address = ?",
    )
    .bind(ip_address)
    .fetch_optional(db)
    .await;

    result.unwrap_or(None).is_some()
}

async fn ban_ip_address(db: &SqlitePool, ip_address: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT OR IGNORE INTO banned_ips (ip_address) VALUES (?)")
        .bind(ip_address)
        .execute(db)
        .await?;
    Ok(())
}

async fn unban_ip_address(db: &SqlitePool, ip_address: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM banned_ips WHERE ip_address = ?")
        .bind(ip_address)
        .execute(db)
        .await?;
    Ok(())
}

async fn log_action(db: &SqlitePool, action: &str, ip_address: &str) {
    let _ = sqlx::query("INSERT INTO audit_log (action, ip_address) VALUES (?, ?)")
        .bind(action)
        .bind(ip_address)
        .execute(db)
        .await;
}

async fn health() -> Json<ApiResponse> {
    Json(ApiResponse {
        message: "ok".to_string(),
    })
}



async fn memory(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<MemoryResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;
 
    let mut sys = state.sys.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: "system lock poisoned".to_string(),
            }),
        )
    })?;
    sys.refresh_all();
 
    Ok(Json(MemoryResponse {
        total_memory_kb: sys.total_memory(),
        used_memory_kb: sys.used_memory(),
        total_swap_kb: sys.total_swap(),
        used_swap_kb: sys.used_swap(),
    }))
}

async fn sysinfo(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<SystemResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;
let mut sys = state.sys.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: "system lock poisoned".to_string(),
            }),
        )
    })?;
    sys.refresh_all();

    Ok(Json(SystemResponse {
        sys_name: System::name().unwrap_or_else(|| "unknown".to_string()),
        kernel_version: System::kernel_version().unwrap_or_else(|| "unknown".to_string()),
        os_version: System::os_version().unwrap_or_else(|| "unknown".to_string()),
        host_name: System::host_name().unwrap_or_else(|| "unknown".to_string()),
    }))
    
}

async fn cpu(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<CpuResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let mut sys = state.sys.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: "system lock poisoned".to_string(),
            }),
        )
    })?;
    sys.refresh_all();

    let cpus: Vec<CpuInfo> = sys
        .cpus()
        .iter()
        .map(|cpu| CpuInfo {
            name: cpu.name().to_string(),
            usage_percent: cpu.cpu_usage(),
            frequency_mhz: cpu.frequency(),
        })
        .collect();

    Ok(Json(CpuResponse {
        cpu_count: cpus.len(),
        cpus,
    }))
}

async fn disks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<DiskResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let disks = Disks::new_with_refreshed_list();
    let disk_infos: Vec<DiskInfo> = disks
        .iter()
        .map(|d| DiskInfo {
            name: d.name().to_string_lossy().to_string(),
            mount_point: d.mount_point().to_string_lossy().to_string(),
            total_bytes: d.total_space(),
            available_bytes: d.available_space(),
            file_system: d.file_system().to_string_lossy().to_string(),
        })
        .collect();

    Ok(Json(DiskResponse { disks: disk_infos }))
}

async fn network(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<NetworkResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let networks = Networks::new_with_refreshed_list();
    let interfaces: Vec<NetworkInfo> = networks
        .iter()
        .map(|(name, data)| NetworkInfo {
            name: name.to_string(),
            received_bytes: data.total_received(),
            transmitted_bytes: data.total_transmitted(),
        })
        .collect();

    Ok(Json(NetworkResponse { interfaces }))
}

async fn uptime(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<UptimeResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    Ok(Json(UptimeResponse {
        uptime_seconds: System::uptime(),
        boot_time: System::boot_time(),
    }))
}

async fn processes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<ProcessResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let mut sys = state.sys.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: "system lock poisoned".to_string(),
            }),
        )
    })?;
    sys.refresh_all();

    let mut procs: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, p)| ProcessInfo {
            pid: pid.as_u32(),
            name: p.name().to_string_lossy().to_string(),
            cpu_usage: p.cpu_usage(),
            memory_bytes: p.memory(),
            status: format!("{:?}", p.status()),
        })
        .collect();

    procs.sort_by(|a, b| b.cpu_usage.partial_cmp(&a.cpu_usage).unwrap_or(std::cmp::Ordering::Equal));
    procs.truncate(50);

    Ok(Json(ProcessResponse {
        process_count: sys.processes().len(),
        processes: procs,
    }))
}

async fn temperatures(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<TemperatureResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let components = Components::new_with_refreshed_list();
    let temps: Vec<ComponentTemp> = components
        .iter()
        .map(|c| ComponentTemp {
            label: c.label().to_string(),
            temperature_c: c.temperature(),
            max_c: c.max(),
            critical_c: c.critical(),
        })
        .collect();

    Ok(Json(TemperatureResponse { components: temps }))
}

async fn load(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LoadResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let avg = System::load_average();

    Ok(Json(LoadResponse {
        one: avg.one,
        five: avg.five,
        fifteen: avg.fifteen,
    }))
}

async fn summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<SummaryResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let mut sys = state.sys.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: "system lock poisoned".to_string(),
            }),
        )
    })?;
    sys.refresh_all();

    let system = SystemResponse {
        sys_name: System::name().unwrap_or_else(|| "unknown".to_string()),
        kernel_version: System::kernel_version().unwrap_or_else(|| "unknown".to_string()),
        os_version: System::os_version().unwrap_or_else(|| "unknown".to_string()),
        host_name: System::host_name().unwrap_or_else(|| "unknown".to_string()),
    };

    let memory = MemoryResponse {
        total_memory_kb: sys.total_memory(),
        used_memory_kb: sys.used_memory(),
        total_swap_kb: sys.total_swap(),
        used_swap_kb: sys.used_swap(),
    };

    let cpus: Vec<CpuInfo> = sys
        .cpus()
        .iter()
        .map(|cpu| CpuInfo {
            name: cpu.name().to_string(),
            usage_percent: cpu.cpu_usage(),
            frequency_mhz: cpu.frequency(),
        })
        .collect();
    let cpu = CpuResponse {
        cpu_count: cpus.len(),
        cpus,
    };

    let avg = System::load_average();
    let load = LoadResponse {
        one: avg.one,
        five: avg.five,
        fifteen: avg.fifteen,
    };

    let uptime = UptimeResponse {
        uptime_seconds: System::uptime(),
        boot_time: System::boot_time(),
    };

    let disk_list = Disks::new_with_refreshed_list();
    let disks: Vec<DiskInfo> = disk_list
        .iter()
        .map(|d| DiskInfo {
            name: d.name().to_string_lossy().to_string(),
            mount_point: d.mount_point().to_string_lossy().to_string(),
            total_bytes: d.total_space(),
            available_bytes: d.available_space(),
            file_system: d.file_system().to_string_lossy().to_string(),
        })
        .collect();

    let nets = Networks::new_with_refreshed_list();
    let network: Vec<NetworkInfo> = nets
        .iter()
        .map(|(name, data)| NetworkInfo {
            name: name.to_string(),
            received_bytes: data.total_received(),
            transmitted_bytes: data.total_transmitted(),
        })
        .collect();

    Ok(Json(SummaryResponse {
        system,
        memory,
        cpu,
        load,
        uptime,
        disks,
        network,
    }))
}

async fn users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<UsersResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let user_list = Users::new_with_refreshed_list();
    let users: Vec<UserInfo> = user_list
        .list()
        .iter()
        .map(|u| UserInfo {
            name: u.name().to_string(),
            groups: u.groups().iter().map(|g| g.name().to_string()).collect(),
        })
        .collect();

    Ok(Json(UsersResponse {
        user_count: users.len(),
        users,
    }))
}

fn parse_range_to_seconds(range: &str) -> Option<i64> {
    let range = range.trim();
    if range.is_empty() {
        return None;
    }
    let (num_str, suffix) = range.split_at(range.len() - 1);
    let num: i64 = num_str.parse().ok()?;
    match suffix {
        "s" => Some(num),
        "m" => Some(num * 60),
        "h" => Some(num * 3600),
        "d" => Some(num * 86400),
        _ => None,
    }
}

async fn history(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HistoryQuery>,
) -> Result<Json<Vec<MetricSnapshot>>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;

    let valid_metrics = ["cpu", "memory", "swap", "load_one", "load_five", "load_fifteen"];
    if !valid_metrics.contains(&params.metric.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiResponse {
                message: format!(
                    "invalid metric '{}', valid: {}",
                    params.metric,
                    valid_metrics.join(", ")
                ),
            }),
        ));
    }

    let seconds = params
        .range
        .as_deref()
        .map(parse_range_to_seconds)
        .unwrap_or(Some(3600))
        .unwrap_or(3600);

    let snapshots = sqlx::query_as::<_, MetricSnapshot>(
        "SELECT id, metric, value, timestamp FROM metric_snapshots \
         WHERE metric = ? AND timestamp >= datetime('now', '-' || ? || ' seconds') \
         ORDER BY id DESC LIMIT 500",
    )
    .bind(&params.metric)
    .bind(seconds)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: format!("db error: {e}"),
            }),
        )
    })?;

    Ok(Json(snapshots))
}

async fn get_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditLog>>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;
 
    let logs = sqlx::query_as::<_, AuditLog>(
        "SELECT id, action, ip_address, timestamp FROM audit_log ORDER BY id DESC LIMIT 100",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: format!("db error: {e}"),
            }),
        )
    })?;
 
    Ok(Json(logs))
}

async fn ban_ip_route(
State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BanIpPayload>,
) -> Result<Json<ApiResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;
    ban_ip_address(&state.db, &payload.ip_address)
        .await
        .map_err(|e| (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: format!("db error: {e}"),
            }),
        ))?;
    Ok(Json(ApiResponse {
        message: format!("IP {} banned", payload.ip_address),
    }))
}




async fn unban_ip_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BanIpPayload>,
) -> Result<Json<ApiResponse>, (StatusCode, Json<ApiResponse>)> {
    check_auth(&headers, &state.api_key)?;
    unban_ip_address(&state.db, &payload.ip_address)
        .await
        .map_err(|e| (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                message: format!("db error: {e}"),
            }),
        ))?;
    
    Ok(Json(ApiResponse {
        message: format!("IP {} unbanned", payload.ip_address),
    }))
}

#[tokio::main]
async fn main() {
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set");

    let db = SqlitePool::connect("sqlite:system_api.db?mode=rwc")
        .await
        .expect("failed to connect to database");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            timestamp TEXT NOT NULL DEFAULT (datetime('now'))
        )",
    )
    .execute(&db)
    .await
    .expect("failed to create table");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS banned_ips (
            ip_address TEXT PRIMARY KEY
        )",
    )
    .execute(&db)
    .await
    .expect("failed to create banned_ips table");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS metric_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            metric TEXT NOT NULL,
            value REAL NOT NULL,
            timestamp TEXT NOT NULL DEFAULT (datetime('now'))
        )",
    )
    .execute(&db)
    .await
    .expect("failed to create metric_snapshots table");

    let state = Arc::new(AppState {
        db,
        sys: Mutex::new(System::new_all()),
        api_key,
    });

    // Background task: record metric snapshots every 30 seconds
    let snapshot_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            let snapshot = {
                let mut sys = match snapshot_state.sys.lock() {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                sys.refresh_all();
                let global_cpu = sys.global_cpu_usage() as f64;
                let total_mem = sys.total_memory() as f64;
                let used_mem = sys.used_memory() as f64;
                let mem_pct = if total_mem > 0.0 { (used_mem / total_mem) * 100.0 } else { 0.0 };
                let total_swap = sys.total_swap() as f64;
                let used_swap = sys.used_swap() as f64;
                let swap_pct = if total_swap > 0.0 { (used_swap / total_swap) * 100.0 } else { 0.0 };
                let avg = System::load_average();
                vec![
                    ("cpu", global_cpu),
                    ("memory", mem_pct),
                    ("swap", swap_pct),
                    ("load_one", avg.one),
                    ("load_five", avg.five),
                    ("load_fifteen", avg.fifteen),
                ]
            };
            for (name, value) in &snapshot {
                let _ = sqlx::query(
                    "INSERT INTO metric_snapshots (metric, value) VALUES (?, ?)",
                )
                .bind(name)
                .bind(value)
                .execute(&snapshot_state.db)
                .await;
            }
        }
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/memory", get(memory))
        .route("/system", get(sysinfo))
        .route("/cpu", get(cpu))
        .route("/disks", get(disks))
        .route("/network", get(network))
        .route("/uptime", get(uptime))
        .route("/processes", get(processes))
        .route("/temperatures", get(temperatures))
        .route("/load", get(load))
        .route("/summary", get(summary))
        .route("/users", get(users))
        .route("/history", get(history))
        .route("/logs", get(get_logs))
        .route("/ban", post(ban_ip_route))
        .route("/unban", post(unban_ip_route))
.layer(middleware::from_fn_with_state(
        state.clone(),
        logging_middleware,
    ))
    .layer(middleware::from_fn_with_state(
        state.clone(),
        banned_ip_middleware,
    )).with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000")
        .await
        .expect("failed to bind");

    println!("listening on http://0.0.0.0:3000");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server error");

    println!("server shut down gracefully");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => println!("\nreceived Ctrl+C, shutting down..."),
        _ = terminate => println!("\nreceived SIGTERM, shutting down..."),
    }
}
