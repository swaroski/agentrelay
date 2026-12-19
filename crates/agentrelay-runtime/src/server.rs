//! Minimal HTTP API for running objectives through a configured runtime.
//!
//! The host supplies a `RuntimeConfig` with tools, policy, signing context,
//! federation policy and memory. Requests carry a `SwarmSpec` and a
//! `UserGrant`; execution is identical to embedding the runtime in Rust.
//! When `auth_token` is set, every task endpoint requires
//! `Authorization: Bearer <token>`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    OutcomeStore, Runtime, RuntimeConfig, RuntimeError, SwarmSpec, TaskOutcome, UserGrant,
};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub runtime: Arc<RuntimeConfig>,
    pub auth_token: Option<String>,
    /// Optional SQLite backing store so outcomes survive a restart.
    pub outcomes: Option<Arc<OutcomeStore>>,
}

#[derive(Debug)]
struct ServerState {
    config: ServerConfig,
    tasks: Mutex<BTreeMap<Uuid, TaskOutcome>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunRequest {
    spec: SwarmSpec,
    grant: UserGrant,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authorized(state: &ServerState, headers: &HeaderMap) -> bool {
    let Some(expected) = &state.config.auth_token else {
        return true;
    };
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| constant_time_eq(token.as_bytes(), expected.as_bytes()))
}

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": message.into() })))
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn submit(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(request): Json<RunRequest>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&state, &headers) {
        return error(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
    }
    let config = (*state.config.runtime).clone();
    let mut runtime = match Runtime::new(config) {
        Ok(runtime) => runtime,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    match runtime.execute(request.spec, request.grant).await {
        Ok(outcome) => {
            let task_id = outcome.task_id;
            if let Some(store) = &state.config.outcomes
                && let Err(e) = store.save(task_id, &outcome)
            {
                return error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("task completed but outcome persistence failed: {e}"),
                );
            }
            if let Ok(mut tasks) = state.tasks.lock() {
                tasks.insert(task_id, outcome.clone());
            }
            (
                StatusCode::OK,
                Json(json!({ "task_id": task_id, "outcome": outcome })),
            )
        }
        Err(e) => error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn get_task(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&state, &headers) {
        return error(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
    }
    let outcome = state
        .tasks
        .lock()
        .ok()
        .and_then(|tasks| tasks.get(&task_id).cloned());
    let outcome = match outcome {
        Some(outcome) => Some(outcome),
        None => match &state.config.outcomes {
            Some(store) => match store.load(task_id) {
                Ok(outcome) => outcome,
                Err(e) => {
                    return error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("outcome store error: {e}"),
                    );
                }
            },
            None => None,
        },
    };
    match outcome {
        Some(outcome) => (
            StatusCode::OK,
            Json(serde_json::to_value(outcome).unwrap_or_else(|_| json!({}))),
        ),
        None => error(StatusCode::NOT_FOUND, "task not found"),
    }
}

/// Build the router for embedding in a larger service or testing.
pub fn router(config: ServerConfig) -> Router {
    let state = Arc::new(ServerState {
        config,
        tasks: Mutex::new(BTreeMap::new()),
    });
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/tasks", post(submit))
        .route("/v1/tasks/{id}", get(get_task))
        .with_state(state)
}

/// Serve the runtime HTTP API on an already bound listener.
pub async fn serve(
    config: ServerConfig,
    listener: tokio::net::TcpListener,
) -> Result<(), RuntimeError> {
    axum::serve(listener, router(config))
        .await
        .map_err(|e| RuntimeError::Http(e.to_string()))
}
