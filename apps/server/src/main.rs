use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::signal;

use sentineltwin_server::app::{build_router, AppState};
use sentineltwin_server::bootstrap::{bootstrap_initial_admin, BootstrapAdminInput};
use sentineltwin_server::config::Settings;
use sentineltwin_server::logging::init_tracing;
use sentineltwin_storage::repositories::{
    PgAuditRepository, PgOrganizationRepository, PgUserRepository,
};
use sentineltwin_storage::{create_lazy_pool, DbPoolConfig};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("bootstrap-admin") {
        if let Err(err) = run_bootstrap_cli(&args[2..]).await {
            eprintln!("Bootstrap failed: {err}");
            std::process::exit(1);
        }
        return;
    }

    let settings = match Settings::from_env() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Configuration validation failed: {err}");
            std::process::exit(1);
        }
    };

    init_tracing(&settings);

    let addr = SocketAddr::new(settings.host, settings.port);
    let (state, supervisor) = AppState::new_with_supervisor(settings.clone());
    let app = build_router(Arc::new(state));

    tracing::info!(
        service = %settings.app_name,
        version = %settings.app_version,
        env = ?settings.environment,
        listen_addr = %addr,
        "Starting SentinelTwin Central Axum Server (PostgreSQL live integration: BLOCKED)"
    );

    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, listen_addr = %addr, "Failed to bind TCP listener");
            std::process::exit(1);
        }
    };

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    supervisor.shutdown().await;

    if let Err(err) = serve_result {
        tracing::error!(error = %err, "Server exited with error");
        std::process::exit(1);
    }

    tracing::info!("SentinelTwin Central Axum Server shutdown complete");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received; draining connections");
}

async fn run_bootstrap_cli(args: &[String]) -> Result<(), String> {
    let mut org_name = None;
    let mut org_slug = None;
    let mut email = None;
    let mut password = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--org-name" => {
                org_name = args.get(i + 1).cloned();
                i += 2;
            }
            "--org-slug" => {
                org_slug = args.get(i + 1).cloned();
                i += 2;
            }
            "--email" => {
                email = args.get(i + 1).cloned();
                i += 2;
            }
            "--password" => {
                password = args.get(i + 1).cloned();
                i += 2;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    let settings = Settings::from_env().map_err(|e| e.to_string())?;
    let db_url = settings
        .database_url
        .ok_or_else(|| "DATABASE_URL must be configured to run bootstrap-admin".to_string())?;
    let db_cfg = DbPoolConfig::new(db_url).map_err(|e| e.to_string())?;
    let pool = create_lazy_pool(&db_cfg).map_err(|e| e.to_string())?;

    let orgs = PgOrganizationRepository::new(pool.clone());
    let users = PgUserRepository::new(pool.clone());
    let audit = PgAuditRepository::new(pool);

    let res = bootstrap_initial_admin(
        &orgs,
        &users,
        &audit,
        BootstrapAdminInput {
            org_name: org_name.ok_or("--org-name is required")?,
            org_slug: org_slug.ok_or("--org-slug is required")?,
            email: email.ok_or("--email is required")?,
            password: password.ok_or("--password is required")?,
        },
    )
    .await?;

    println!(
        "Bootstrap complete:\n  org_id: {}\n  admin_user_id: {}\n  enrollment_key (save now; not stored in plaintext): {}",
        res.org_id, res.admin_user_id, res.enrollment_key
    );
    Ok(())
}
