//! Board/category management shared by the web admin UI and CLI.

use anyhow::{Context, bail};
use sqlx::{FromRow, SqlitePool};

pub const BOARD_NAME_MAX: usize = 80;
pub const BOARD_SLUG_MAX: usize = 80;
pub const BOARD_DESCRIPTION_MAX: usize = 240;

#[derive(Clone, FromRow)]
pub struct BoardRecord {
    pub db_id: i64,
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub description: String,
    pub created_at: String,
    pub active_thread_count: i64,
    pub total_thread_count: i64,
}

#[derive(Debug, Clone)]
pub struct BoardInput {
    pub name: String,
    pub slug: String,
    pub description: String,
    pub id: i64,
}

pub fn slugify(input: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for c in input.chars().flat_map(|c| c.to_lowercase()) {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    slug.trim_matches('-').to_string()
}

pub fn normalize_board_input(
    name: &str,
    slug: Option<&str>,
    description: &str,
    id: i64,
) -> anyhow::Result<BoardInput> {
    let name = compact_whitespace(name);
    if name.len() < 2 || name.len() > BOARD_NAME_MAX {
        bail!("board name must be 2-{BOARD_NAME_MAX} characters");
    }

    let raw_slug = slug.unwrap_or("").trim();
    let slug = if raw_slug.is_empty() {
        slugify(&name)
    } else {
        slugify(raw_slug)
    };
    if slug.len() < 2 || slug.len() > BOARD_SLUG_MAX {
        bail!("board slug must be 2-{BOARD_SLUG_MAX} lowercase letters, numbers, or dashes");
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        bail!("board slug may only contain lowercase letters, numbers, and dashes");
    }

    let description = compact_whitespace(description);
    if description.is_empty() || description.len() > BOARD_DESCRIPTION_MAX {
        bail!("board description must be 1-{BOARD_DESCRIPTION_MAX} characters");
    }

    if !(1..=100_000).contains(&id) {
        bail!("board id must be between 1 and 100000");
    }

    Ok(BoardInput {
        name,
        slug,
        description,
        id,
    })
}

pub async fn list_boards(db: &SqlitePool) -> anyhow::Result<Vec<BoardRecord>> {
    Ok(sqlx::query_as::<_, BoardRecord>(&format!(
        "{BOARD_LIST_SQL} ORDER BY c.sort_order ASC, c.name ASC"
    ))
    .fetch_all(db)
    .await?)
}

pub async fn get_board(db: &SqlitePool, board_id: i64) -> anyhow::Result<Option<BoardRecord>> {
    Ok(
        sqlx::query_as::<_, BoardRecord>(&format!("{BOARD_LIST_SQL} WHERE c.id = ?"))
            .bind(board_id)
            .fetch_optional(db)
            .await?,
    )
}

pub async fn get_board_by_public_id(
    db: &SqlitePool,
    public_id: i64,
) -> anyhow::Result<Option<BoardRecord>> {
    Ok(
        sqlx::query_as::<_, BoardRecord>(&format!("{BOARD_LIST_SQL} WHERE c.sort_order = ?"))
            .bind(public_id)
            .fetch_optional(db)
            .await?,
    )
}

pub async fn next_board_public_id(db: &SqlitePool) -> anyhow::Result<i64> {
    let max_id: Option<i64> = sqlx::query_scalar("SELECT MAX(sort_order) FROM categories")
        .fetch_one(db)
        .await?;
    Ok(max_id.unwrap_or(0) + 1)
}

pub async fn create_board(db: &SqlitePool, input: BoardInput) -> anyhow::Result<i64> {
    ensure_unique_board(db, None, &input.name, &input.slug, input.id).await?;
    let id = sqlx::query_scalar::<_, i64>(
        r#"
        INSERT INTO categories (name, slug, description, sort_order)
        VALUES (?, ?, ?, ?)
        RETURNING id
        "#,
    )
    .bind(&input.name)
    .bind(&input.slug)
    .bind(&input.description)
    .bind(input.id)
    .fetch_one(db)
    .await
    .context("failed to create board")?;
    Ok(id)
}

pub async fn update_board(db: &SqlitePool, board_id: i64, input: BoardInput) -> anyhow::Result<()> {
    ensure_board_exists(db, board_id).await?;
    ensure_unique_board(db, Some(board_id), &input.name, &input.slug, input.id).await?;
    sqlx::query(
        r#"
        UPDATE categories
        SET name = ?, slug = ?, description = ?, sort_order = ?
        WHERE id = ?
        "#,
    )
    .bind(&input.name)
    .bind(&input.slug)
    .bind(&input.description)
    .bind(input.id)
    .bind(board_id)
    .execute(db)
    .await
    .context("failed to update board")?;
    Ok(())
}

pub async fn delete_board(db: &SqlitePool, board_id: i64) -> anyhow::Result<Vec<String>> {
    ensure_board_exists(db, board_id).await?;
    let mut tx = db.begin().await?;
    let mut paths = Vec::new();
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT image_path FROM threads WHERE (category_id = ? OR board_id = ?) AND image_path IS NOT NULL",
        )
        .bind(board_id)
        .bind(board_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            r#"
            SELECT ta.storage_path
            FROM thread_attachments ta
            JOIN threads t ON t.id = ta.thread_id
            WHERE t.category_id = ? OR t.board_id = ?
            "#,
        )
        .bind(board_id)
        .bind(board_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT image_path FROM posts WHERE thread_id IN (SELECT id FROM threads WHERE category_id = ? OR board_id = ?) AND image_path IS NOT NULL",
        )
        .bind(board_id)
        .bind(board_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT file_path FROM posts WHERE thread_id IN (SELECT id FROM threads WHERE category_id = ? OR board_id = ?) AND file_path IS NOT NULL",
        )
        .bind(board_id)
        .bind(board_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            r#"
            SELECT pa.storage_path
            FROM post_attachments pa
            JOIN posts p ON p.id = pa.post_id
            JOIN threads t ON t.id = p.thread_id
            WHERE t.category_id = ? OR t.board_id = ?
            "#,
        )
        .bind(board_id)
        .bind(board_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    sqlx::query(
        r#"
        DELETE FROM threads
        WHERE id IN (
            SELECT id FROM threads WHERE category_id = ? OR board_id = ?
        )
        "#,
    )
    .bind(board_id)
    .bind(board_id)
    .execute(&mut *tx)
    .await
    .context("failed to delete board threads")?;
    sqlx::query("DELETE FROM categories WHERE id = ?")
        .bind(board_id)
        .execute(&mut *tx)
        .await
        .context("failed to delete board")?;
    tx.commit().await?;
    Ok(paths)
}

async fn ensure_board_exists(db: &SqlitePool, board_id: i64) -> anyhow::Result<()> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM categories WHERE id = ?")
        .bind(board_id)
        .fetch_optional(db)
        .await?;
    if exists.is_none() {
        bail!("unknown board id {board_id}");
    }
    Ok(())
}

async fn ensure_unique_board(
    db: &SqlitePool,
    exclude_id: Option<i64>,
    name: &str,
    slug: &str,
    public_id: i64,
) -> anyhow::Result<()> {
    let exclude_id = exclude_id.unwrap_or(-1);
    let name_conflict: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM categories WHERE id != ? AND name = ? COLLATE NOCASE LIMIT 1",
    )
    .bind(exclude_id)
    .bind(name)
    .fetch_optional(db)
    .await?;
    if let Some(id) = name_conflict {
        bail!("board name is already used by board #{id}");
    }

    let slug_conflict: Option<i64> =
        sqlx::query_scalar("SELECT id FROM categories WHERE id != ? AND slug = ? LIMIT 1")
            .bind(exclude_id)
            .bind(slug)
            .fetch_optional(db)
            .await?;
    if let Some(id) = slug_conflict {
        bail!("board slug is already used by board #{id}");
    }

    let id_conflict: Option<i64> =
        sqlx::query_scalar("SELECT id FROM categories WHERE id != ? AND sort_order = ? LIMIT 1")
            .bind(exclude_id)
            .bind(public_id)
            .fetch_optional(db)
            .await?;
    if let Some(id) = id_conflict {
        bail!("board id is already used by board #{id}");
    }
    Ok(())
}

fn compact_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

const BOARD_LIST_SQL: &str = r#"
    SELECT
        c.id AS db_id,
        c.sort_order AS id,
        c.name,
        c.slug,
        c.description,
        c.created_at,
        (
            SELECT COUNT(*)
            FROM threads t
            WHERE t.category_id = c.id
              AND t.is_deleted = 0
        ) AS active_thread_count,
        (
            SELECT COUNT(*)
            FROM threads t
            WHERE t.category_id = c.id OR t.board_id = c.id
        ) AS total_thread_count
    FROM categories c
"#;
