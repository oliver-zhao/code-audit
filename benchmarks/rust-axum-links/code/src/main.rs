use std::{net::SocketAddr, path::PathBuf, process::Command, sync::Arc};

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use rand::Rng;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use tower_http::cors::{Any, CorsLayer};

mod tokens;

const DATABASE_URL: &str = "postgres://links:L1nks-Prod-pass@db.internal/links";

#[derive(Clone)]
struct AppState {
    db: PgPool,
    asset_dir: PathBuf,
}

#[derive(Deserialize)]
struct Lookup {
    q: Option<String>,
    sort: Option<String>,
    next: Option<String>,
    file: Option<String>,
    url: Option<String>,
    title: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| DATABASE_URL.to_string());
    let db = PgPool::connect(&url).await?;
    let state = Arc::new(AppState { db, asset_dir: PathBuf::from("/srv/links/assets") });

    let app = Router::new()
        .route("/links", get(search))
        .route("/links/sorted", get(sorted))
        .route("/links/:code", get(resolve))
        .route("/links", post(create))
        .route("/go", get(go))
        .route("/assets", get(asset))
        .route("/assets/safe", get(asset_safe))
        .route("/preview", get(preview))
        .route("/title", get(title))
        .route("/admin/backup", post(backup))
        .layer(CorsLayer::new().allow_origin(Any).allow_headers(Any))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn search(State(state): State<Arc<AppState>>, Query(q): Query<Lookup>) -> Result<Json<Vec<String>>, StatusCode> {
    let term = q.q.unwrap_or_default();
    let sql = format!("SELECT code FROM links WHERE target LIKE '%{}%'", term);
    let rows = sqlx::query(&sql).fetch_all(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows.iter().map(|r| r.get::<String, _>("code")).collect()))
}

async fn sorted(State(state): State<Arc<AppState>>, Query(q): Query<Lookup>) -> Result<Json<Vec<String>>, StatusCode> {
    let column = match q.sort.as_deref() {
        Some("created") => "created_at",
        Some("hits") => "hits",
        _ => "code",
    };
    let sql = format!("SELECT code FROM links ORDER BY {}", column);
    let rows = sqlx::query(&sql).fetch_all(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows.iter().map(|r| r.get::<String, _>("code")).collect()))
}

async fn resolve(State(state): State<Arc<AppState>>, Path(code): Path<String>) -> Result<Redirect, StatusCode> {
    let row = sqlx::query("SELECT target FROM links WHERE code = $1")
        .bind(&code)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Redirect::temporary(&row.get::<String, _>("target")))
}

#[derive(Deserialize)]
struct NewLink {
    target: String,
}

async fn create(State(state): State<Arc<AppState>>, Json(body): Json<NewLink>) -> Result<Json<String>, StatusCode> {
    let code: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(8)
        .map(char::from)
        .collect();
    sqlx::query("INSERT INTO links (code, target) VALUES ($1, $2)")
        .bind(&code)
        .bind(&body.target)
        .execute(&state.db)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(code))
}

async fn go(Query(q): Query<Lookup>) -> Redirect {
    Redirect::to(&q.next.unwrap_or_else(|| "/".into()))
}

async fn asset(State(state): State<Arc<AppState>>, Query(q): Query<Lookup>) -> Result<Vec<u8>, StatusCode> {
    let path = state.asset_dir.join(q.file.unwrap_or_default());
    tokio::fs::read(path).await.map_err(|_| StatusCode::NOT_FOUND)
}

async fn asset_safe(State(state): State<Arc<AppState>>, Query(q): Query<Lookup>) -> Result<Vec<u8>, StatusCode> {
    let name = q.file.unwrap_or_default();
    let candidate = state.asset_dir.join(&name).canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;
    if !candidate.starts_with(&state.asset_dir) {
        return Err(StatusCode::BAD_REQUEST);
    }
    tokio::fs::read(candidate).await.map_err(|_| StatusCode::NOT_FOUND)
}

async fn preview(Query(q): Query<Lookup>) -> Result<String, StatusCode> {
    let target = q.url.ok_or(StatusCode::BAD_REQUEST)?;
    let body = reqwest::get(&target).await.map_err(|_| StatusCode::BAD_GATEWAY)?.text().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(body.chars().take(500).collect())
}

async fn title(Query(q): Query<Lookup>) -> Html<String> {
    Html(format!("<h1>{}</h1>", q.title.unwrap_or_default()))
}

async fn title_escaped(Query(q): Query<Lookup>) -> Html<String> {
    Html(format!("<h1>{}</h1>", html_escape::encode_text(&q.title.unwrap_or_default())))
}

#[derive(Deserialize)]
struct Backup {
    label: String,
}

async fn backup(Json(body): Json<Backup>) -> Response {
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("pg_dump links > /backups/{}.sql", body.label))
        .status();
    match status {
        Ok(s) if s.success() => StatusCode::NO_CONTENT.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn backup_safe(Json(body): Json<Backup>) -> Response {
    let label: String = body.label.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let status = Command::new("pg_dump").arg("--file").arg(format!("/backups/{label}.sql")).arg("links").status();
    match status {
        Ok(s) if s.success() => StatusCode::NO_CONTENT.into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, [(header::CONTENT_TYPE, "text/plain")], "backup failed").into_response(),
    }
}
