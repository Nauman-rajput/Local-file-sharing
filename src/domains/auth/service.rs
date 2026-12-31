use crate::app::state::AppState;
use crate::domains::devices::models::{LoginErr, RegisteredDevice};
use crate::domains::devices::repository::{hash_password_argon2, verify_password_hash};

pub(crate) async fn verify_login_async(
    state: &AppState,
    device_id_opt: Option<String>,
    password: String,
) -> Result<RegisteredDevice, LoginErr> {
    if password.is_empty() {
        return Err(LoginErr::Invalid);
    }
    let candidates = state
        .device_mgr
        .read()
        .unwrap()
        .credential_candidates(device_id_opt.as_deref());
    if candidates.is_empty() {
        return Err(LoginErr::Invalid);
    }

    let _permit = state
        .argon2_semaphore
        .acquire()
        .await
        .map_err(|_| LoginErr::Invalid)?;

    let pw_check = password.clone();
    let matches = tokio::task::spawn_blocking(move || {
        let mut found = Vec::new();
        for (id, salt, hash) in candidates {
            let (ok, needs_upgrade) = verify_password_hash(&salt, &hash, &pw_check);
            if ok {
                found.push((id, needs_upgrade));
            }
        }
        found
    })
    .await
    .unwrap_or_default();

    match matches.len() {
        1 => {
            let (matched_id, needs_upgrade) = &matches[0];
            if *needs_upgrade {
                let pw_upgrade = password;
                if let Ok(Ok(new_hash)) =
                    tokio::task::spawn_blocking(move || hash_password_argon2(&pw_upgrade)).await
                {
                    let _ = state
                        .device_mgr
                        .write()
                        .unwrap()
                        .apply_password_hash(matched_id, new_hash);
                }
            }
            state
                .device_mgr
                .read()
                .unwrap()
                .get_device(matched_id)
                .ok_or(LoginErr::Invalid)
        }
        0 => Err(LoginErr::Invalid),
        _ => Err(LoginErr::Ambiguous),
    }
}
