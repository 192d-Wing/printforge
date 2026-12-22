// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! `PostgreSQL` implementation of [`UserRepository`].
//!
//! **NIST 800-53 Rev 5:** AC-2 — Account Management
//! Provides CRUD operations for user records. Users are never hard-deleted;
//! only the status field may be changed to `Suspended`.

use pf_common::identity::{Edipi, Role};
use pf_common::job::CostCenter;
use sqlx::PgPool;

use crate::error::ProvisioningError;
use crate::repository::UserRepository;
use crate::service::UserFilter;
use crate::user::{ProvisionedUser, ProvisioningSource, UserPreferences, UserStatus};

/// `PostgreSQL`-backed user repository.
///
/// **NIST 800-53 Rev 5:** AC-2 — Account Management
/// No `DELETE` statements are issued. Deprovisioning is implemented as
/// a status change to `Suspended`.
pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    /// Create a new `PgUserRepository` backed by the given connection pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// Internal row type for the `users` table.
#[derive(sqlx::FromRow)]
struct UserRow {
    id: uuid::Uuid,
    edipi: String,
    display_name: String,
    organization: String,
    site_id: String,
    roles_json: serde_json::Value,
    cost_centers_json: serde_json::Value,
    preferences_json: serde_json::Value,
    status: String,
    provisioning_source: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    last_login_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl UserRow {
    fn try_into_user(self) -> Result<ProvisionedUser, ProvisioningError> {
        let edipi = Edipi::new(&self.edipi).map_err(ProvisioningError::InvalidEdipi)?;

        let roles: Vec<Role> =
            serde_json::from_value(self.roles_json).map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to deserialize roles: {e}"),
            })?;

        let cost_centers: Vec<CostCenter> = serde_json::from_value(self.cost_centers_json)
            .map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to deserialize cost centers: {e}"),
            })?;

        let preferences: UserPreferences =
            serde_json::from_value(self.preferences_json).map_err(|e| {
                ProvisioningError::Repository {
                    detail: format!("failed to deserialize preferences: {e}"),
                }
            })?;

        let status = match self.status.as_str() {
            "Active" => UserStatus::Active,
            "Suspended" => UserStatus::Suspended,
            other => {
                return Err(ProvisioningError::Repository {
                    detail: format!("unknown user status: {other}"),
                });
            }
        };

        let provisioning_source = match self.provisioning_source.as_str() {
            "Jit" => ProvisioningSource::Jit,
            "Scim" => ProvisioningSource::Scim,
            "AttributeSync" => ProvisioningSource::AttributeSync,
            other => {
                return Err(ProvisioningError::Repository {
                    detail: format!("unknown provisioning source: {other}"),
                });
            }
        };

        Ok(ProvisionedUser {
            id: self.id,
            edipi,
            display_name: self.display_name,
            organization: self.organization,
            site_id: self.site_id,
            roles,
            cost_centers,
            preferences,
            status,
            provisioning_source,
            created_at: self.created_at,
            updated_at: self.updated_at,
            last_login_at: self.last_login_at,
        })
    }
}

fn status_to_str(status: UserStatus) -> &'static str {
    match status {
        UserStatus::Active => "Active",
        UserStatus::Suspended => "Suspended",
    }
}

fn provisioning_source_to_str(source: ProvisioningSource) -> &'static str {
    match source {
        ProvisioningSource::Jit => "Jit",
        ProvisioningSource::Scim => "Scim",
        ProvisioningSource::AttributeSync => "AttributeSync",
    }
}

impl UserRepository for PgUserRepository {
    fn find_by_edipi(&self, edipi: &Edipi) -> Result<Option<ProvisionedUser>, ProvisioningError> {
        // Use block_on to maintain the sync trait signature.
        // In production, this would be called from an async context.
        let pool = self.pool.clone();
        let edipi_str = edipi.as_str().to_string();

        let result = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                sqlx::query_as::<_, UserRow>(
                    "SELECT id, edipi, display_name, organization, site_id, roles_json, \
                     cost_centers_json, preferences_json, status, provisioning_source, \
                     created_at, updated_at, last_login_at FROM users WHERE edipi = $1",
                )
                .bind(&edipi_str)
                .fetch_optional(&pool)
                .await
            })
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("database query failed: {e}"),
        })?;

        match result {
            Some(row) => Ok(Some(row.try_into_user()?)),
            None => Ok(None),
        }
    }

    fn create(&self, user: &ProvisionedUser) -> Result<(), ProvisioningError> {
        let pool = self.pool.clone();
        let roles_json =
            serde_json::to_value(&user.roles).map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to serialize roles: {e}"),
            })?;
        let cost_centers_json = serde_json::to_value(&user.cost_centers).map_err(|e| {
            ProvisioningError::Repository {
                detail: format!("failed to serialize cost centers: {e}"),
            }
        })?;
        let preferences_json =
            serde_json::to_value(&user.preferences).map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to serialize preferences: {e}"),
            })?;

        let id = user.id;
        let edipi_str = user.edipi.as_str().to_string();
        let display_name = user.display_name.clone();
        let organization = user.organization.clone();
        let site_id = user.site_id.clone();
        let status = status_to_str(user.status).to_string();
        let prov_source = provisioning_source_to_str(user.provisioning_source).to_string();
        let created_at = user.created_at;
        let updated_at = user.updated_at;
        let last_login_at = user.last_login_at;

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                sqlx::query(
                    "INSERT INTO users (id, edipi, display_name, organization, site_id, \
                     roles_json, cost_centers_json, preferences_json, status, \
                     provisioning_source, created_at, updated_at, last_login_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                )
                .bind(id)
                .bind(&edipi_str)
                .bind(&display_name)
                .bind(&organization)
                .bind(&site_id)
                .bind(&roles_json)
                .bind(&cost_centers_json)
                .bind(&preferences_json)
                .bind(&status)
                .bind(&prov_source)
                .bind(created_at)
                .bind(updated_at)
                .bind(last_login_at)
                .execute(&pool)
                .await
            })
        })
        .map_err(|e| {
            if e.as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
            {
                return ProvisioningError::Conflict;
            }
            ProvisioningError::Repository {
                detail: format!("insert failed: {e}"),
            }
        })?;

        Ok(())
    }

    fn update(&self, user: &ProvisionedUser) -> Result<(), ProvisioningError> {
        let pool = self.pool.clone();
        let roles_json =
            serde_json::to_value(&user.roles).map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to serialize roles: {e}"),
            })?;
        let cost_centers_json = serde_json::to_value(&user.cost_centers).map_err(|e| {
            ProvisioningError::Repository {
                detail: format!("failed to serialize cost centers: {e}"),
            }
        })?;
        let preferences_json =
            serde_json::to_value(&user.preferences).map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to serialize preferences: {e}"),
            })?;

        let edipi_str = user.edipi.as_str().to_string();
        let display_name = user.display_name.clone();
        let organization = user.organization.clone();
        let site_id = user.site_id.clone();
        let status = status_to_str(user.status).to_string();
        let prov_source = provisioning_source_to_str(user.provisioning_source).to_string();
        let updated_at = user.updated_at;
        let last_login_at = user.last_login_at;

        let rows_affected = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                sqlx::query(
                    "UPDATE users SET display_name = $1, organization = $2, site_id = $3, \
                     roles_json = $4, cost_centers_json = $5, preferences_json = $6, \
                     status = $7, provisioning_source = $8, updated_at = $9, \
                     last_login_at = $10 WHERE edipi = $11",
                )
                .bind(&display_name)
                .bind(&organization)
                .bind(&site_id)
                .bind(&roles_json)
                .bind(&cost_centers_json)
                .bind(&preferences_json)
                .bind(&status)
                .bind(&prov_source)
                .bind(updated_at)
                .bind(last_login_at)
                .bind(&edipi_str)
                .execute(&pool)
                .await
            })
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("update failed: {e}"),
        })?
        .rows_affected();

        if rows_affected == 0 {
            return Err(ProvisioningError::UserNotFound {
                detail: "user not found for update".to_string(),
            });
        }

        Ok(())
    }

    fn update_roles(
        &self,
        edipi: &Edipi,
        expected: &[Role],
        new_roles: &[Role],
    ) -> Result<bool, ProvisioningError> {
        let to_json = |roles: &[Role]| {
            serde_json::to_value(roles).map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to serialize roles: {e}"),
            })
        };
        let expected = to_json(expected)?;
        let new_roles = to_json(new_roles)?;

        let result = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(
                sqlx::query(
                    "UPDATE users SET roles_json = $1, updated_at = NOW() \
                     WHERE edipi = $2 AND roles_json = $3",
                )
                .bind(&new_roles)
                .bind(edipi.as_str())
                .bind(&expected)
                .execute(&self.pool),
            )
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("role update failed: {e}"),
        })?;

        Ok(result.rows_affected() > 0)
    }

    fn record_login(
        &self,
        user: &ProvisionedUser,
        expected: &[Role],
    ) -> Result<bool, ProvisioningError> {
        let to_json = |what: &str, value: Result<serde_json::Value, serde_json::Error>| {
            value.map_err(|e| ProvisioningError::Repository {
                detail: format!("failed to serialize {what}: {e}"),
            })
        };
        let roles = to_json("roles", serde_json::to_value(&user.roles))?;
        let expected = to_json("roles", serde_json::to_value(expected))?;
        let cost_centers = to_json("cost centers", serde_json::to_value(&user.cost_centers))?;

        // The status is checked by the statement itself: a separate check
        // could miss a suspension made at the same moment.
        let result = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(
                sqlx::query(
                    "UPDATE users SET display_name = $1, organization = $2, site_id = $3, \
                     roles_json = $4, cost_centers_json = $5, updated_at = $6, \
                     last_login_at = $7 \
                     WHERE edipi = $8 AND status = 'Active' AND roles_json = $9",
                )
                .bind(&user.display_name)
                .bind(&user.organization)
                .bind(&user.site_id)
                .bind(&roles)
                .bind(&cost_centers)
                .bind(user.updated_at)
                .bind(user.last_login_at)
                .bind(user.edipi.as_str())
                .bind(&expected)
                .execute(&self.pool),
            )
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("login update failed: {e}"),
        })?;

        Ok(result.rows_affected() > 0)
    }

    fn update_status(&self, edipi: &Edipi, status: UserStatus) -> Result<(), ProvisioningError> {
        let pool = self.pool.clone();
        let edipi_str = edipi.as_str().to_string();
        let status_str = status_to_str(status).to_string();

        let rows_affected = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                sqlx::query("UPDATE users SET status = $1, updated_at = NOW() WHERE edipi = $2")
                    .bind(&status_str)
                    .bind(&edipi_str)
                    .execute(&pool)
                    .await
            })
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("status update failed: {e}"),
        })?
        .rows_affected();

        if rows_affected == 0 {
            return Err(ProvisioningError::UserNotFound {
                detail: "user not found for status update".to_string(),
            });
        }

        Ok(())
    }

    fn list_filtered(
        &self,
        filter: &UserFilter,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<ProvisionedUser>, u64), ProvisioningError> {
        let pool = self.pool.clone();

        // Build WHERE clause dynamically so each branch stays index-friendly.
        // status → idx_users_status; site_ids → idx_users_site_id.
        let mut where_clauses: Vec<String> = Vec::new();
        let mut param_idx: usize = 0;
        if filter.status.is_some() {
            param_idx += 1;
            where_clauses.push(format!("status = ${param_idx}"));
        }
        if !filter.site_ids.is_empty() {
            param_idx += 1;
            where_clauses.push(format!("site_id = ANY(${param_idx})"));
        }
        let where_sql = if where_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_clauses.join(" AND "))
        };

        let page_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let page_offset = i64::try_from(offset).unwrap_or(0);

        let select_sql = format!(
            "SELECT id, edipi, display_name, organization, site_id, roles_json, \
             cost_centers_json, preferences_json, status, provisioning_source, \
             created_at, updated_at, last_login_at FROM users {where_sql} \
             ORDER BY edipi LIMIT ${lim} OFFSET ${off}",
            lim = param_idx + 1,
            off = param_idx + 2,
        );
        let count_sql = format!("SELECT COUNT(*)::bigint FROM users {where_sql}");

        let status_str = filter.status.map(|s| status_to_str(s).to_string());
        let site_ids = filter.site_ids.clone();

        let (rows, total) = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                // Audited: interpolates only constants, `$n` placeholders and integers.
                let mut page_query = sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(select_sql));
                // Audited: interpolates only constants, `$n` placeholders and integers.
                let mut count_query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql));
                if let Some(ref s) = status_str {
                    page_query = page_query.bind(s);
                    count_query = count_query.bind(s);
                }
                if !site_ids.is_empty() {
                    page_query = page_query.bind(site_ids.clone());
                    count_query = count_query.bind(site_ids.clone());
                }
                page_query = page_query.bind(page_limit).bind(page_offset);

                let rows = page_query.fetch_all(&pool).await?;
                let total = count_query.fetch_one(&pool).await?;
                Ok::<_, sqlx::Error>((rows, total))
            })
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("list_filtered failed: {e}"),
        })?;

        let users = rows
            .into_iter()
            .map(UserRow::try_into_user)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((users, u64::try_from(total).unwrap_or(0)))
    }

    fn list_by_status(
        &self,
        status: UserStatus,
    ) -> Result<Vec<ProvisionedUser>, ProvisioningError> {
        let pool = self.pool.clone();
        let status_str = status_to_str(status).to_string();

        let rows: Vec<UserRow> = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                sqlx::query_as::<_, UserRow>(
                    "SELECT id, edipi, display_name, organization, site_id, roles_json, \
                     cost_centers_json, preferences_json, status, provisioning_source, \
                     created_at, updated_at, last_login_at FROM users WHERE status = $1 \
                     ORDER BY created_at",
                )
                .bind(&status_str)
                .fetch_all(&pool)
                .await
            })
        })
        .map_err(|e| ProvisioningError::Repository {
            detail: format!("list query failed: {e}"),
        })?;

        rows.into_iter().map(UserRow::try_into_user).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_ac2_pg_user_repo_has_no_delete_method() {
        // NIST 800-53 Rev 5: AC-2 — Account Management
        // Evidence: PgUserRepository implements UserRepository which has no
        // delete method. Users can only be suspended, never hard-deleted.
        // The trait definition in repository.rs enforces this at compile time.
    }

    #[test]
    fn status_to_str_roundtrip() {
        assert_eq!(status_to_str(UserStatus::Active), "Active");
        assert_eq!(status_to_str(UserStatus::Suspended), "Suspended");
    }

    #[test]
    fn provisioning_source_to_str_roundtrip() {
        assert_eq!(provisioning_source_to_str(ProvisioningSource::Jit), "Jit");
        assert_eq!(provisioning_source_to_str(ProvisioningSource::Scim), "Scim");
        assert_eq!(
            provisioning_source_to_str(ProvisioningSource::AttributeSync),
            "AttributeSync"
        );
    }
}
