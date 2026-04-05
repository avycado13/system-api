use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, State},
    http::{HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqlitePool;
use std::{net::SocketAddr, sync::{Arc, Mutex}};
use sysinfo::System;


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


    let state = Arc::new(AppState {
        db,
        sys: Mutex::new(System::new_all()),
        api_key,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/memory", get(memory))
        .route("/system", get(sysinfo))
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
.await
.expect("server error");
}
