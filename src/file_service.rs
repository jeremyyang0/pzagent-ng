//! 受控流式文件管理服务（支持工作区/全盘目录浏览、流式下载、原子分块上传、建目录与安全删除）。

use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf};

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sysinfo::Disks;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

pub const COMPUTER_VIRTUAL_ROOT: &str = "__computer__";
pub const MAX_UPLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const MAX_TEXT_WRITE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
pub const MAX_TEXT_EDIT_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB
const DEFAULT_READ_LIMIT_LINES: usize = 200;
const MAX_READ_LIMIT_LINES: usize = 1000;
const DEFAULT_READ_MAX_BYTES: usize = 32 * 1024;
const MAX_READ_MAX_BYTES: usize = 256 * 1024;
const LARGE_TAIL_WINDOW_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB tail window for huge logs
const DEFAULT_GLOB_MAX_DEPTH: usize = 8;
const MAX_GLOB_DEPTH: usize = 20;
const DEFAULT_GLOB_LIMIT: usize = 100;
const MAX_GLOB_LIMIT: usize = 500;
const MAX_GLOB_SCANNED_ENTRIES: usize = 50_000;
const DEFAULT_GREP_MAX_MATCHES: usize = 50;
const MAX_GREP_MATCHES: usize = 200;
const DEFAULT_GREP_MAX_FILES: usize = 200;
const MAX_GREP_FILES: usize = 500;
const DEFAULT_GREP_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GREP_FILE_BYTES: u64 = 16 * 1024 * 1024;
const GREP_RESPONSE_BUDGET_BYTES: usize = 64 * 1024;
const GREP_REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const GREP_MAX_LINE_CHARS: usize = 500;
const GREP_MAX_CTX_CHARS: usize = 300;

const WINDOWS_PROTECTED_PREFIXES: &[&str] = &[
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
];

const POSIX_PROTECTED_PATHS: &[&str] = &[
    "/", "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev",
    "/root",
];

#[derive(Debug, Clone)]
pub struct FileError {
    pub status: StatusCode,
    pub message: String,
}

impl FileError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(default)]
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRootEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRootsResponse {
    pub allow_full_disk: bool,
    pub workspace_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_dir: Option<String>,
    pub roots: Vec<FileRootEntry>,
    pub shortcuts: Vec<FileRootEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileListResponse {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub entries: Vec<FileEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileMkdirRequest {
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileRenameRequest {
    pub path: String,
    #[serde(default)]
    pub new_name: Option<String>,
    #[serde(default)]
    pub target_path: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRenameResponse {
    pub ok: bool,
    pub old_path: String,
    pub new_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileUploadResponse {
    pub ok: bool,
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileReadRequest {
    pub path: String,
    #[serde(default)]
    pub offset_line: Option<usize>,
    #[serde(default)]
    pub limit_lines: Option<usize>,
    #[serde(default)]
    pub tail_lines: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileReadResponse {
    pub path: String,
    pub size: u64,
    pub encoding: String,
    pub is_binary: bool,
    pub total_lines: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub truncated: bool,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileWriteRequest {
    pub path: String,
    pub content: String,
    #[serde(default = "default_true_flag")]
    pub overwrite: bool,
    #[serde(default = "default_true_flag")]
    pub create_parents: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileWriteResponse {
    pub ok: bool,
    pub path: String,
    pub size: u64,
    pub created: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileEditRequest {
    pub path: String,
    pub old_text: String,
    pub new_text: String,
    #[serde(default)]
    pub replace_all: bool,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEditResponse {
    pub ok: bool,
    pub path: String,
    pub replacements: usize,
    pub encoding: String,
    pub dry_run: bool,
    pub diff_preview: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileGlobRequest {
    #[serde(default)]
    pub path: Option<String>,
    pub pattern: String,
    #[serde(default)]
    pub include_dirs: Option<bool>,
    #[serde(default)]
    pub case_insensitive: Option<bool>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub sort: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobEntry {
    pub name: String,
    pub relative_path: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(skip)]
    pub mtime_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileGlobResponse {
    pub root: String,
    pub pattern: String,
    pub total_matched: usize,
    pub returned: usize,
    pub scanned_entries: usize,
    pub truncated: bool,
    pub entries: Vec<GlobEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileGrepRequest {
    #[serde(default)]
    pub path: Option<String>,
    pub pattern: String,
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default)]
    pub is_regex: Option<bool>,
    #[serde(default)]
    pub case_insensitive: Option<bool>,
    #[serde(default)]
    pub context_lines: Option<usize>,
    #[serde(default)]
    pub max_matches: Option<usize>,
    #[serde(default)]
    pub max_files: Option<usize>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_file_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrepContextLine {
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrepMatch {
    pub path: String,
    pub relative_path: String,
    pub line: usize,
    pub text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<GrepContextLine>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<GrepContextLine>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileGrepResponse {
    pub root: String,
    pub pattern: String,
    pub is_regex: bool,
    pub files_scanned: usize,
    pub files_matched: usize,
    pub files_skipped_binary: usize,
    pub files_skipped_large: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tail_window_only: bool,
    pub total_matches: usize,
    pub returned_matches: usize,
    pub truncated: bool,
    pub matches: Vec<GrepMatch>,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Clone)]
pub struct FileService {
    workspace_dir: PathBuf,
    allow_full_disk: bool,
}

impl FileService {
    pub fn new(workspace_dir: PathBuf, allow_full_disk: bool) -> Self {
        Self {
            workspace_dir,
            allow_full_disk,
        }
    }

    /// 校验单个文件名，禁止路径分隔符、`..`、NUL 与 Windows 非法字符。
    pub fn validate_filename(raw: &str) -> Result<String, FileError> {
        let name = raw.trim();
        if name.is_empty() {
            return Err(FileError::bad_request("文件名不能为空"));
        }
        if name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(FileError::bad_request("文件名包含非法路径字符"));
        }
        if cfg!(windows) && name.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')) {
            return Err(FileError::bad_request("文件名包含 Windows 不允许的字符"));
        }
        Ok(name.to_owned())
    }

    /// 解析目标路径并按 `allow_full_disk` 策略实施沙箱校验。
    pub fn resolve_path(&self, raw: Option<&str>, must_exist: bool) -> Result<PathBuf, FileError> {
        let workspace_abs = normalize_clean_path(
            &std::fs::canonicalize(&self.workspace_dir).unwrap_or_else(|_| self.workspace_dir.clone()),
        );
        let candidate = match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => workspace_abs.clone(),
            Some(text) => {
                if text.contains('\0') {
                    return Err(FileError::bad_request("路径包含非法空字节"));
                }
                let p = Path::new(text);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    workspace_abs.join(p)
                }
            }
        };

        let resolved = if candidate.exists() {
            normalize_clean_path(
                &std::fs::canonicalize(&candidate).map_err(|e| FileError::internal(e.to_string()))?,
            )
        } else if must_exist {
            return Err(FileError::not_found(format!(
                "路径不存在: {}",
                candidate.display()
            )));
        } else {
            lexical_normalize(&candidate)
        };

        if !self.allow_full_disk && !is_path_within(&resolved, &workspace_abs) {
            return Err(FileError::forbidden("当前配置仅允许访问工作区目录内的文件"));
        }
        Ok(resolved)
    }

    /// 列出目录项（支持 `__computer__` 虚拟根目录查看本机盘符或 `/`）。
    pub async fn list_dir(&self, raw_path: Option<&str>) -> Result<FileListResponse, FileError> {
        if raw_path.map(str::trim) == Some(COMPUTER_VIRTUAL_ROOT) {
            if !self.allow_full_disk {
                return Err(FileError::forbidden("当前配置已禁用全盘浏览"));
            }
            return Ok(list_computer_roots());
        }

        let dir = self.resolve_path(raw_path, true)?;
        if !dir.is_dir() {
            return Err(FileError::bad_request(format!(
                "目标不是目录: {}",
                dir.display()
            )));
        }

        let mut entries = Vec::new();
        let mut rd = tokio::fs::read_dir(&dir)
            .await
            .map_err(|e| FileError::internal(format!("读取目录失败: {e}")))?;

        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| FileError::internal(format!("遍历目录项失败: {e}")))?
        {
            let entry_path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            // 使用 symlink_metadata 避免触发损坏符号链接/NTFS 联接点报错
            let Ok(meta) = tokio::fs::symlink_metadata(&entry_path).await else {
                continue;
            };
            let is_dir = meta.is_dir();
            let size = if is_dir { 0 } else { meta.len() };
            let modified_at = meta
                .modified()
                .ok()
                .map(|st| DateTime::<Utc>::from(st).to_rfc3339());
            let workspace_abs = normalize_clean_path(
                &std::fs::canonicalize(&self.workspace_dir)
                    .unwrap_or_else(|_| self.workspace_dir.clone()),
            );
            let protected = is_protected_system_path(&entry_path)
                || paths_equal_case_aware(&entry_path, &workspace_abs);
            entries.push(FileEntry {
                name,
                path: clean_display_path(&entry_path),
                is_dir,
                size,
                modified_at,
                protected,
            });
        }

        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let parent = dir
            .parent()
            .map(clean_display_path)
            .or_else(|| self.allow_full_disk.then(|| COMPUTER_VIRTUAL_ROOT.to_owned()));

        Ok(FileListResponse {
            path: clean_display_path(&dir),
            parent,
            entries,
        })
    }

    /// 返回工作区、盘符（含空间容量）与常用快捷目录清单。
    pub fn list_roots(&self) -> FileRootsResponse {
        let workspace_abs = normalize_clean_path(
            &std::fs::canonicalize(&self.workspace_dir).unwrap_or_else(|_| self.workspace_dir.clone()),
        );
        let workspace_str = clean_display_path(&workspace_abs);

        let mut shortcuts = vec![FileRootEntry {
            name: "Agent 工作区".to_owned(),
            path: workspace_str.clone(),
            kind: "workspace".to_owned(),
            total_bytes: None,
            available_bytes: None,
        }];

        let home_dir = std::env::var("USERPROFILE")
            .ok()
            .or_else(|| std::env::var("HOME").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && Path::new(s).is_dir());

        let mut roots = Vec::new();
        if self.allow_full_disk {
            let disks = Disks::new_with_refreshed_list();
            #[cfg(windows)]
            {
                for letter in b'A'..=b'Z' {
                    let drive = format!("{}:\\", letter as char);
                    if !Path::new(&drive).exists() {
                        continue;
                    }
                    let disk = disks.iter().find(|d| {
                        clean_display_path(d.mount_point())
                            .trim_end_matches('\\')
                            .eq_ignore_ascii_case(&format!("{}:", letter as char))
                    });
                    roots.push(FileRootEntry {
                        name: format!("{}:", letter as char),
                        path: drive,
                        kind: "drive".to_owned(),
                        total_bytes: disk.map(|d| d.total_space()),
                        available_bytes: disk.map(|d| d.available_space()),
                    });
                }
            }
            #[cfg(not(windows))]
            {
                let root_disk = disks
                    .iter()
                    .find(|d| d.mount_point() == Path::new("/"));
                roots.push(FileRootEntry {
                    name: "/".to_owned(),
                    path: "/".to_owned(),
                    kind: "drive".to_owned(),
                    total_bytes: root_disk.map(|d| d.total_space()),
                    available_bytes: root_disk.map(|d| d.available_space()),
                });
            }

            if let Some(ref home) = home_dir {
                shortcuts.push(FileRootEntry {
                    name: "用户目录".to_owned(),
                    path: home.clone(),
                    kind: "home".to_owned(),
                    total_bytes: None,
                    available_bytes: None,
                });
                let desktop = Path::new(home).join("Desktop");
                if desktop.is_dir() {
                    shortcuts.push(FileRootEntry {
                        name: "桌面".to_owned(),
                        path: clean_display_path(&desktop),
                        kind: "shortcut".to_owned(),
                        total_bytes: None,
                        available_bytes: None,
                    });
                }
            }
            let tmp = std::env::temp_dir();
            if tmp.is_dir() {
                shortcuts.push(FileRootEntry {
                    name: "临时目录".to_owned(),
                    path: clean_display_path(&tmp),
                    kind: "temp".to_owned(),
                    total_bytes: None,
                    available_bytes: None,
                });
            }
        } else {
            roots.push(FileRootEntry {
                name: "工作区".to_owned(),
                path: workspace_str.clone(),
                kind: "workspace".to_owned(),
                total_bytes: None,
                available_bytes: None,
            });
        }

        FileRootsResponse {
            allow_full_disk: self.allow_full_disk,
            workspace_dir: workspace_str,
            home_dir: if self.allow_full_disk { home_dir } else { None },
            roots,
            shortcuts,
        }
    }

    pub async fn rename_path(&self, req: &FileRenameRequest) -> Result<FileRenameResponse, FileError> {
        let src = self.resolve_path(Some(&req.path), true)?;
        let workspace_abs = normalize_clean_path(
            &std::fs::canonicalize(&self.workspace_dir).unwrap_or_else(|_| self.workspace_dir.clone()),
        );
        if is_protected_system_path(&src) || paths_equal_case_aware(&src, &workspace_abs) {
            return Err(FileError::forbidden("禁止重命名系统受保护路径或 Agent 工作区根目录"));
        }

        let dst = if let Some(target_raw) = req.target_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            self.resolve_path(Some(target_raw), false)?
        } else if let Some(new_name_raw) = req.new_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let safe_name = Self::validate_filename(new_name_raw)?;
            let parent = src
                .parent()
                .ok_or_else(|| FileError::bad_request("无法确定源路径的父目录"))?;
            self.resolve_path(Some(&clean_display_path(&parent.join(safe_name))), false)?
        } else {
            return Err(FileError::bad_request("必须提供 new_name 或 target_path"));
        };

        if is_protected_system_path(&dst) || paths_equal_case_aware(&dst, &workspace_abs) {
            return Err(FileError::forbidden("目标路径位于受保护目录，拒绝操作"));
        }
        if paths_equal_case_aware(&src, &dst) {
            return Ok(FileRenameResponse {
                ok: true,
                old_path: clean_display_path(&src),
                new_path: clean_display_path(&dst),
            });
        }
        if dst.exists() && !req.overwrite {
            return Err(FileError::bad_request("目标路径已存在"));
        }
        if dst.exists() && req.overwrite {
            let meta = tokio::fs::symlink_metadata(&dst)
                .await
                .map_err(|e| FileError::internal(format!("检查目标路径失败: {e}")))?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return Err(FileError::bad_request("不支持覆盖已存在的目录"));
            }
            tokio::fs::remove_file(&dst)
                .await
                .map_err(|e| FileError::internal(format!("清理覆盖目标失败: {e}")))?;
        }
        tokio::fs::rename(&src, &dst)
            .await
            .map_err(|e| FileError::internal(format!("重命名失败: {e}")))?;

        Ok(FileRenameResponse {
            ok: true,
            old_path: clean_display_path(&src),
            new_path: clean_display_path(&dst),
        })
    }

    pub async fn create_dir(&self, raw_path: &str) -> Result<String, FileError> {
        let target = self.resolve_path(Some(raw_path), false)?;
        if is_protected_system_path(&target) {
            return Err(FileError::forbidden("禁止在系统受保护路径下创建目录"));
        }
        tokio::fs::create_dir_all(&target)
            .await
            .map_err(|e| FileError::internal(format!("创建目录失败: {e}")))?;
        Ok(clean_display_path(&target))
    }

    pub async fn delete_path(&self, raw_path: &str) -> Result<String, FileError> {
        let target = self.resolve_path(Some(raw_path), true)?;
        if is_protected_system_path(&target) {
            return Err(FileError::forbidden(format!(
                "拒绝删除系统受保护路径: {}",
                target.display()
            )));
        }
        let workspace_abs = normalize_clean_path(
            &std::fs::canonicalize(&self.workspace_dir).unwrap_or_else(|_| self.workspace_dir.clone()),
        );
        if paths_equal_case_aware(&target, &workspace_abs) {
            return Err(FileError::forbidden("拒绝删除 Agent 工作区根目录"));
        }

        let meta = tokio::fs::symlink_metadata(&target)
            .await
            .map_err(|e| FileError::internal(format!("读取目标属性失败: {e}")))?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            tokio::fs::remove_dir_all(&target)
                .await
                .map_err(|e| FileError::internal(format!("删除目录失败: {e}")))?;
        } else {
            tokio::fs::remove_file(&target)
                .await
                .map_err(|e| FileError::internal(format!("删除文件失败: {e}")))?;
        }
        Ok(clean_display_path(&target))
    }

    /// 原子流式写入上传文件（先写 `.part` 临时文件，完成后重命名落位）。
    pub async fn save_upload_bytes(
        &self,
        raw_dir: Option<&str>,
        filename: &str,
        overwrite: bool,
        data: &[u8],
    ) -> Result<FileUploadResponse, FileError> {
        if data.len() as u64 > MAX_UPLOAD_BYTES {
            return Err(FileError::bad_request("上传文件超过 2GB 上限"));
        }
        let safe_name = Self::validate_filename(filename)?;
        let dir = self.resolve_path(raw_dir, false)?;
        if is_protected_system_path(&dir) {
            return Err(FileError::forbidden("禁止向系统受保护目录上传文件"));
        }
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| FileError::internal(format!("创建目标目录失败: {e}")))?;

        let target = dir.join(&safe_name);
        if target.exists() && !overwrite {
            return Err(FileError::bad_request("目标文件已存在且未开启 overwrite"));
        }
        let part_path = dir.join(format!(".{safe_name}.{}.part", uuid::Uuid::new_v4().simple()));
        let mut file = tokio::fs::File::create(&part_path)
            .await
            .map_err(|e| FileError::internal(format!("创建临时上传文件失败: {e}")))?;
        if let Err(err) = file.write_all(data).await {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(FileError::internal(format!("写入上传数据失败: {err}")));
        }
        if let Err(err) = file.flush().await {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(FileError::internal(format!("刷盘上传数据失败: {err}")));
        }
        drop(file);

        if target.exists() && overwrite {
            let _ = tokio::fs::remove_file(&target).await;
        }
        tokio::fs::rename(&part_path, &target)
            .await
            .map_err(|e| {
                let _ = std::fs::remove_file(&part_path);
                FileError::internal(format!("替换目标文件失败: {e}"))
            })?;

        Ok(FileUploadResponse {
            ok: true,
            path: clean_display_path(&target),
            size: data.len() as u64,
        })
    }

    /// 受控文本分页读取（面向日志/配置文件排查，支持按行切片、末尾 tail、二进制识别与 UTF-8/GB18030 解码）。
    pub async fn read_text_slice(&self, req: &FileReadRequest) -> Result<FileReadResponse, FileError> {
        let raw = req.path.trim();
        if raw.is_empty() {
            return Err(FileError::bad_request("path 参数不能为空"));
        }
        let target = self.resolve_path(Some(raw), true)?;
        if !target.is_file() {
            return Err(FileError::bad_request(format!(
                "目标路径不是普通文件: {}",
                target.display()
            )));
        }

        let meta = tokio::fs::metadata(&target)
            .await
            .map_err(|e| FileError::internal(format!("读取文件属性失败: {e}")))?;
        let file_size = meta.len();
        let display_path = clean_display_path(&target);

        let max_bytes = req
            .max_bytes
            .unwrap_or(DEFAULT_READ_MAX_BYTES)
            .clamp(512, MAX_READ_MAX_BYTES);
        let limit_lines = req
            .limit_lines
            .unwrap_or(DEFAULT_READ_LIMIT_LINES)
            .clamp(1, MAX_READ_LIMIT_LINES);

        let mut file = tokio::fs::File::open(&target)
            .await
            .map_err(|e| FileError::internal(format!("打开文件失败: {e}")))?;

        let mut seeked_tail = false;
        let bytes = if req.tail_lines.is_some() && file_size > LARGE_TAIL_WINDOW_BYTES {
            seeked_tail = true;
            let start = file_size - LARGE_TAIL_WINDOW_BYTES;
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .map_err(|e| FileError::internal(format!("定位文件末尾失败: {e}")))?;
            let mut buf = Vec::with_capacity(LARGE_TAIL_WINDOW_BYTES as usize);
            file.read_to_end(&mut buf)
                .await
                .map_err(|e| FileError::internal(format!("读取文件失败: {e}")))?;
            // 丢弃首个可能被截断的残缺行
            if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                buf.drain(..=pos);
            }
            buf
        } else if file_size > LARGE_TAIL_WINDOW_BYTES {
            // 非 tail 模式读取超大文件时最多预读 4 MiB 窗口，避免 OOM
            let mut buf = vec![0u8; LARGE_TAIL_WINDOW_BYTES as usize];
            let n = file
                .read(&mut buf)
                .await
                .map_err(|e| FileError::internal(format!("读取文件失败: {e}")))?;
            buf.truncate(n);
            buf
        } else {
            let mut buf = Vec::with_capacity(file_size as usize);
            file.read_to_end(&mut buf)
                .await
                .map_err(|e| FileError::internal(format!("读取文件失败: {e}")))?;
            buf
        };

        let sample_len = bytes.len().min(8192);
        if bytes[..sample_len].contains(&0) {
            return Ok(FileReadResponse {
                path: display_path,
                size: file_size,
                encoding: "binary".to_owned(),
                is_binary: true,
                total_lines: 0,
                start_line: 0,
                end_line: 0,
                truncated: false,
                content: String::new(),
            });
        }

        let (decoded, encoding) = decode_text_lossy(&bytes);
        let lines: Vec<&str> = decoded.lines().collect();
        let total_lines = lines.len();

        if total_lines == 0 {
            return Ok(FileReadResponse {
                path: display_path,
                size: file_size,
                encoding: encoding.to_owned(),
                is_binary: false,
                total_lines: 0,
                start_line: 0,
                end_line: 0,
                truncated: false,
                content: String::new(),
            });
        }

        let (start_idx, max_count) = if let Some(tail) = req.tail_lines {
            let take = tail.clamp(1, MAX_READ_LIMIT_LINES);
            (total_lines.saturating_sub(take), take)
        } else {
            let offset = req.offset_line.unwrap_or(1).max(1);
            ((offset - 1).min(total_lines), limit_lines)
        };

        let mut content = String::new();
        let mut taken = 0usize;
        let mut hit_byte_cap = false;
        for line in lines.iter().skip(start_idx).take(max_count) {
            let sep = if taken > 0 { 1 } else { 0 };
            if content.len() + sep + line.len() > max_bytes {
                if taken == 0 {
                    // 单行本身超过 max_bytes 时按 UTF-8 字符边界截断
                    let clipped = clip_utf8_bytes(line, max_bytes);
                    content.push_str(clipped);
                    taken = 1;
                }
                hit_byte_cap = true;
                break;
            }
            if sep == 1 {
                content.push('\n');
            }
            content.push_str(line);
            taken += 1;
        }

        let end_idx = start_idx + taken;
        let truncated =
            hit_byte_cap || seeked_tail || end_idx < total_lines || file_size > LARGE_TAIL_WINDOW_BYTES;

        Ok(FileReadResponse {
            path: display_path,
            size: file_size,
            encoding: encoding.to_owned(),
            is_binary: false,
            total_lines,
            start_line: if taken == 0 { 0 } else { start_idx + 1 },
            end_line: if taken == 0 { 0 } else { end_idx },
            truncated,
            content,
        })
    }

    /// 原子写入文本文件（先写临时 `.part` 再重命名替换，拦截系统受保护路径）。
    pub async fn write_text_file(
        &self,
        req: &FileWriteRequest,
    ) -> Result<FileWriteResponse, FileError> {
        let raw = req.path.trim();
        if raw.is_empty() {
            return Err(FileError::bad_request("path 参数不能为空"));
        }
        if req.content.len() > MAX_TEXT_WRITE_BYTES {
            return Err(FileError::bad_request(format!(
                "文本写入超过 {} MiB 上限",
                MAX_TEXT_WRITE_BYTES / (1024 * 1024)
            )));
        }

        let target = self.resolve_path(Some(raw), false)?;
        if is_protected_system_path(&target) {
            return Err(FileError::forbidden(format!(
                "禁止写入系统受保护路径: {}",
                target.display()
            )));
        }
        let parent = target
            .parent()
            .ok_or_else(|| FileError::bad_request("无法解析目标父目录"))?;
        if is_protected_system_path(parent) && !parent.starts_with(&self.workspace_dir) {
            return Err(FileError::forbidden(format!(
                "禁止向系统受保护目录写入文件: {}",
                parent.display()
            )));
        }
        let existed = target.exists();
        if existed && target.is_dir() {
            return Err(FileError::bad_request("目标路径是目录，无法覆盖为文件"));
        }
        if existed && !req.overwrite {
            return Err(FileError::conflict("目标文件已存在且未允许覆盖"));
        }
        if !parent.exists() {
            if req.create_parents {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| FileError::internal(format!("创建父目录失败: {e}")))?;
            } else {
                return Err(FileError::not_found(format!(
                    "父目录不存在: {}",
                    parent.display()
                )));
            }
        }

        let bytes = req.content.as_bytes();
        atomic_write_bytes(&target, bytes).await?;

        Ok(FileWriteResponse {
            ok: true,
            path: clean_display_path(&target),
            size: bytes.len() as u64,
            created: !existed,
        })
    }

    /// 原子精确局部文本替换（支持 `dry_run` 生成真实 Diff 预览供审批卡片展示）。
    pub async fn edit_text_file(&self, req: &FileEditRequest) -> Result<FileEditResponse, FileError> {
        let raw = req.path.trim();
        if raw.is_empty() {
            return Err(FileError::bad_request("path 参数不能为空"));
        }
        if req.old_text.is_empty() {
            return Err(FileError::bad_request("old_text 不能为空"));
        }
        if req.old_text == req.new_text {
            return Err(FileError::bad_request("new_text 与 old_text 完全相同，无需修改"));
        }

        let target = self.resolve_path(Some(raw), true)?;
        if !target.is_file() {
            return Err(FileError::bad_request("目标路径不是普通文件"));
        }
        if is_protected_system_path(&target) {
            return Err(FileError::forbidden(format!(
                "禁止修改系统受保护路径: {}",
                target.display()
            )));
        }

        let meta = tokio::fs::metadata(&target)
            .await
            .map_err(|e| FileError::internal(format!("读取文件属性失败: {e}")))?;
        if meta.len() > MAX_TEXT_EDIT_BYTES {
            return Err(FileError::bad_request(format!(
                "目标文件超过 {} MiB，不支持直接文本编辑",
                MAX_TEXT_EDIT_BYTES / (1024 * 1024)
            )));
        }

        let raw_bytes = tokio::fs::read(&target)
            .await
            .map_err(|e| FileError::internal(format!("读取目标文件失败: {e}")))?;
        let sample_len = raw_bytes.len().min(8192);
        if raw_bytes[..sample_len].contains(&0) {
            return Err(FileError::bad_request("目标文件为二进制文件，不支持文本替换"));
        }

        let (original, encoding) = decode_text_lossy(&raw_bytes);
        let match_count = original.matches(&req.old_text).count();
        if match_count == 0 {
            return Err(FileError::conflict("未在目标文件中找到匹配的 old_text"));
        }
        if match_count > 1 && !req.replace_all {
            return Err(FileError::conflict(format!(
                "old_text 在文件中命中 {match_count} 处，请提供更多上下文或显式开启 replace_all"
            )));
        }

        let updated = if req.replace_all {
            original.replace(&req.old_text, &req.new_text)
        } else {
            original.replacen(&req.old_text, &req.new_text, 1)
        };
        let replacements = if req.replace_all { match_count } else { 1 };
        let diff_preview = build_compact_diff(&clean_display_path(&target), &original, &updated);

        if !req.dry_run {
            let encoded: Vec<u8> = if encoding == "gb18030" {
                let (cow, _, _) = encoding_rs::GB18030.encode(&updated);
                cow.into_owned()
            } else {
                updated.into_bytes()
            };
            atomic_write_bytes(&target, &encoded).await?;
        }

        Ok(FileEditResponse {
            ok: true,
            path: clean_display_path(&target),
            replacements,
            encoding: encoding.to_owned(),
            dry_run: req.dry_run,
            diff_preview,
        })
    }

    /// 受控递归 Glob 文件检索（禁止跟随目录软链、带深度/扫描总数/返回上限与沙箱校验）。
    pub async fn glob_files(&self, req: &FileGlobRequest) -> Result<FileGlobResponse, FileError> {
        let pattern = req.pattern.trim();
        if pattern.is_empty() {
            return Err(FileError::bad_request("pattern 参数不能为空"));
        }
        let root = self.resolve_path(req.path.as_deref(), true)?;
        if !root.is_dir() {
            return Err(FileError::bad_request(format!(
                "目标不是目录: {}",
                root.display()
            )));
        }

        let include_dirs = req.include_dirs.unwrap_or(false);
        let case_insensitive = req.case_insensitive.unwrap_or(true);
        let max_depth = req
            .max_depth
            .unwrap_or(DEFAULT_GLOB_MAX_DEPTH)
            .clamp(1, MAX_GLOB_DEPTH);
        let limit = req
            .limit
            .unwrap_or(DEFAULT_GLOB_LIMIT)
            .clamp(1, MAX_GLOB_LIMIT);
        let sort_by_path = req
            .sort
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("path"));
        let matcher = compile_glob_matcher(pattern, case_insensitive)?;
        let skip_git = !pattern.contains(".git");

        let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
        queue.push_back((root.clone(), String::new(), 0));

        let mut scanned_entries = 0usize;
        let mut hit_scan_cap = false;
        let mut matched: Vec<GlobEntry> = Vec::new();

        while let Some((dir_path, rel_prefix, depth)) = queue.pop_front() {
            if scanned_entries >= MAX_GLOB_SCANNED_ENTRIES {
                hit_scan_cap = true;
                break;
            }
            let Ok(mut rd) = tokio::fs::read_dir(&dir_path).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                if scanned_entries >= MAX_GLOB_SCANNED_ENTRIES {
                    hit_scan_cap = true;
                    break;
                }
                scanned_entries += 1;
                let entry_path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(meta) = tokio::fs::symlink_metadata(&entry_path).await else {
                    continue;
                };
                let is_symlink = meta.file_type().is_symlink();
                let is_dir = meta.is_dir() && !is_symlink;
                if is_dir && skip_git && name == ".git" {
                    continue;
                }

                let rel_path = if rel_prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{rel_prefix}/{name}")
                };

                if is_dir && depth + 1 < max_depth {
                    queue.push_back((entry_path.clone(), rel_path.clone(), depth + 1));
                }

                if is_dir && !include_dirs {
                    continue;
                }
                if matcher.is_match(&rel_path, &name) {
                    let (modified_at, mtime_ms) = meta
                        .modified()
                        .ok()
                        .map(|st| {
                            let dt = DateTime::<Utc>::from(st);
                            (Some(dt.to_rfc3339()), dt.timestamp_millis())
                        })
                        .unwrap_or((None, 0));
                    matched.push(GlobEntry {
                        name,
                        relative_path: rel_path,
                        path: clean_display_path(&entry_path),
                        is_dir,
                        size: if is_dir { 0 } else { meta.len() },
                        modified_at,
                        mtime_ms,
                    });
                }
            }
        }

        if sort_by_path {
            matched.sort_by(|a, b| {
                a.relative_path
                    .to_lowercase()
                    .cmp(&b.relative_path.to_lowercase())
            });
        } else {
            matched.sort_by(|a, b| {
                b.mtime_ms
                    .cmp(&a.mtime_ms)
                    .then_with(|| a.relative_path.cmp(&b.relative_path))
            });
        }

        let total_matched = matched.len();
        let truncated = hit_scan_cap || total_matched > limit;
        matched.truncate(limit);

        Ok(FileGlobResponse {
            root: clean_display_path(&root),
            pattern: pattern.to_owned(),
            total_matched,
            returned: matched.len(),
            scanned_entries,
            truncated,
            entries: matched,
        })
    }

    /// 受控文本/日志关键词与正则检索（支持单文件或递归目录 + glob 过滤，自动跳过二进制与 UTF-8/GB18030 解码）。
    pub async fn grep_files(&self, req: &FileGrepRequest) -> Result<FileGrepResponse, FileError> {
        let pattern = req.pattern.trim();
        if pattern.is_empty() {
            return Err(FileError::bad_request("pattern 参数不能为空"));
        }
        let target = self.resolve_path(req.path.as_deref(), true)?;
        let is_regex = req.is_regex.unwrap_or(false);
        let case_insensitive = req.case_insensitive.unwrap_or(true);
        let context_lines = req.context_lines.unwrap_or(0).min(5);
        let max_matches = req
            .max_matches
            .unwrap_or(DEFAULT_GREP_MAX_MATCHES)
            .clamp(1, MAX_GREP_MATCHES);
        let max_files = req
            .max_files
            .unwrap_or(DEFAULT_GREP_MAX_FILES)
            .clamp(1, MAX_GREP_FILES);
        let max_depth = req
            .max_depth
            .unwrap_or(DEFAULT_GLOB_MAX_DEPTH)
            .clamp(1, MAX_GLOB_DEPTH);
        let max_file_bytes = req
            .max_file_bytes
            .unwrap_or(DEFAULT_GREP_MAX_FILE_BYTES)
            .clamp(64 * 1024, MAX_GREP_FILE_BYTES);

        let expr = if is_regex {
            pattern.to_owned()
        } else {
            regex::escape(pattern)
        };
        let re = RegexBuilder::new(&expr)
            .size_limit(GREP_REGEX_SIZE_LIMIT)
            .case_insensitive(case_insensitive)
            .build()
            .map_err(|e| FileError::bad_request(format!("正则表达式不合法: {e}")))?;

        let file_glob = match req.glob.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(g) => Some(compile_glob_matcher(g, true)?),
            None => None,
        };

        let mut candidates: Vec<(PathBuf, String, u64, i64)> = Vec::new();
        let single_file_mode = target.is_file();
        let mut hit_file_cap = false;

        if single_file_mode {
            let meta = tokio::fs::metadata(&target)
                .await
                .map_err(|e| FileError::internal(format!("读取文件属性失败: {e}")))?;
            let rel = target
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| clean_display_path(&target));
            candidates.push((target.clone(), rel, meta.len(), 0));
        } else if target.is_dir() {
            let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
            queue.push_back((target.clone(), String::new(), 0));
            let mut scanned_entries = 0usize;
            while let Some((dir_path, rel_prefix, depth)) = queue.pop_front() {
                if scanned_entries >= MAX_GLOB_SCANNED_ENTRIES {
                    hit_file_cap = true;
                    break;
                }
                let Ok(mut rd) = tokio::fs::read_dir(&dir_path).await else {
                    continue;
                };
                while let Ok(Some(entry)) = rd.next_entry().await {
                    if scanned_entries >= MAX_GLOB_SCANNED_ENTRIES {
                        hit_file_cap = true;
                        break;
                    }
                    scanned_entries += 1;
                    let entry_path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    let Ok(meta) = tokio::fs::symlink_metadata(&entry_path).await else {
                        continue;
                    };
                    let is_symlink = meta.file_type().is_symlink();
                    if is_symlink {
                        continue;
                    }
                    let rel_path = if rel_prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel_prefix}/{name}")
                    };
                    if meta.is_dir() {
                        if name != ".git" && depth + 1 < max_depth {
                            queue.push_back((entry_path, rel_path, depth + 1));
                        }
                        continue;
                    }
                    if let Some(ref gm) = file_glob {
                        if !gm.is_match(&rel_path, &name) {
                            continue;
                        }
                    }
                    let mtime_ms = meta
                        .modified()
                        .ok()
                        .map(|st| DateTime::<Utc>::from(st).timestamp_millis())
                        .unwrap_or(0);
                    candidates.push((entry_path, rel_path, meta.len(), mtime_ms));
                }
            }
            // 按修改时间倒序扫描，优先命中最新日志与报告
            candidates.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.1.cmp(&b.1)));
            if candidates.len() > max_files {
                hit_file_cap = true;
                candidates.truncate(max_files);
            }
        } else {
            return Err(FileError::bad_request(format!(
                "目标既不是文件也不是目录: {}",
                target.display()
            )));
        }

        let mut files_scanned = 0usize;
        let mut files_matched = 0usize;
        let mut files_skipped_binary = 0usize;
        let mut files_skipped_large = 0usize;
        let mut tail_window_only = false;
        let mut total_matches = 0usize;
        let mut matches: Vec<GrepMatch> = Vec::new();
        let mut approx_bytes = 0usize;
        let mut hit_output_cap = false;

        for (file_path, rel_path, file_size, _) in candidates {
            if file_size > max_file_bytes && !single_file_mode {
                files_skipped_large += 1;
                continue;
            }
            let bytes = if single_file_mode && file_size > max_file_bytes {
                tail_window_only = true;
                let Ok(mut f) = tokio::fs::File::open(&file_path).await else {
                    continue;
                };
                if f.seek(std::io::SeekFrom::Start(file_size - max_file_bytes))
                    .await
                    .is_err()
                {
                    continue;
                }
                let mut buf = Vec::with_capacity(max_file_bytes as usize);
                if f.read_to_end(&mut buf).await.is_err() {
                    continue;
                }
                if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                    buf.drain(..=pos);
                }
                buf
            } else {
                match tokio::fs::read(&file_path).await {
                    Ok(b) => b,
                    Err(_) => continue,
                }
            };

            let sample_len = bytes.len().min(8192);
            if bytes[..sample_len].contains(&0) {
                files_skipped_binary += 1;
                continue;
            }

            files_scanned += 1;
            let (decoded, _) = decode_text_lossy(&bytes);
            let lines: Vec<&str> = decoded.lines().collect();
            let display_p = clean_display_path(&file_path);
            let mut file_hit = false;

            for (idx, line_str) in lines.iter().enumerate() {
                if !re.is_match(line_str) {
                    continue;
                }
                if !file_hit {
                    file_hit = true;
                    files_matched += 1;
                }
                total_matches += 1;
                if matches.len() >= max_matches || approx_bytes >= GREP_RESPONSE_BUDGET_BYTES {
                    hit_output_cap = true;
                    continue;
                }

                let text = clip_chars_str(line_str, GREP_MAX_LINE_CHARS);
                let mut before = Vec::new();
                let mut after = Vec::new();
                if context_lines > 0 {
                    let lo = idx.saturating_sub(context_lines);
                    for i in lo..idx {
                        before.push(GrepContextLine {
                            line: i + 1,
                            text: clip_chars_str(lines[i], GREP_MAX_CTX_CHARS),
                        });
                    }
                    let hi = (idx + 1 + context_lines).min(lines.len());
                    for i in (idx + 1)..hi {
                        after.push(GrepContextLine {
                            line: i + 1,
                            text: clip_chars_str(lines[i], GREP_MAX_CTX_CHARS),
                        });
                    }
                }
                approx_bytes += display_p.len()
                    + rel_path.len()
                    + text.len()
                    + before.iter().map(|c| c.text.len() + 16).sum::<usize>()
                    + after.iter().map(|c| c.text.len() + 16).sum::<usize>()
                    + 64;

                matches.push(GrepMatch {
                    path: display_p.clone(),
                    relative_path: rel_path.clone(),
                    line: idx + 1,
                    text,
                    before,
                    after,
                });
            }
        }

        let truncated =
            hit_file_cap || hit_output_cap || tail_window_only || total_matches > matches.len();
        Ok(FileGrepResponse {
            root: clean_display_path(&target),
            pattern: pattern.to_owned(),
            is_regex,
            files_scanned,
            files_matched,
            files_skipped_binary,
            files_skipped_large,
            tail_window_only,
            total_matches,
            returned_matches: matches.len(),
            truncated,
            matches,
        })
    }
}

async fn atomic_write_bytes(target: &Path, data: &[u8]) -> Result<(), FileError> {
    let parent = target
        .parent()
        .ok_or_else(|| FileError::internal("无法解析目标父目录"))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let part_path = parent.join(format!(".{name}.{}.part", uuid::Uuid::new_v4().simple()));
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| FileError::internal(format!("创建临时文件失败: {e}")))?;
    if let Err(err) = file.write_all(data).await {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(FileError::internal(format!("写入临时文件失败: {err}")));
    }
    if let Err(err) = file.flush().await {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(FileError::internal(format!("刷盘临时文件失败: {err}")));
    }
    drop(file);

    #[cfg(windows)]
    if target.exists() {
        let _ = tokio::fs::remove_file(target).await;
    }
    tokio::fs::rename(&part_path, target)
        .await
        .map_err(|e| {
            let _ = std::fs::remove_file(&part_path);
            FileError::internal(format!("原子替换目标文件失败: {e}"))
        })?;
    Ok(())
}

fn decode_text_lossy(bytes: &[u8]) -> (String, &'static str) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        (s.to_owned(), "utf-8")
    } else {
        let (cow, _, _) = encoding_rs::GB18030.decode(bytes);
        (cow.into_owned(), "gb18030")
    }
}

fn clip_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn clip_chars_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let head: String = s.chars().take(max_chars).collect();
        format!("{head}…")
    }
}

struct GlobMatcher {
    re: regex::Regex,
    has_slash: bool,
}

impl GlobMatcher {
    fn is_match(&self, relative_path: &str, name: &str) -> bool {
        if self.has_slash {
            self.re.is_match(relative_path)
        } else {
            self.re.is_match(name) || self.re.is_match(relative_path)
        }
    }
}

fn compile_glob_matcher(pattern: &str, case_insensitive: bool) -> Result<GlobMatcher, FileError> {
    let normalized = pattern.trim().replace('\\', "/");
    let has_slash = normalized.contains('/');
    let chars: Vec<char> = normalized.chars().collect();
    let mut out = String::from("^");
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        out.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        out.push_str(".*");
                        i += 2;
                    }
                } else {
                    out.push_str(if has_slash { "[^/]*" } else { ".*" });
                    i += 1;
                }
            }
            '?' => {
                out.push_str(if has_slash { "[^/]" } else { "." });
                i += 1;
            }
            '{' => {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '}') {
                    let body: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                    let parts: Vec<String> = body
                        .split(',')
                        .map(|seg| regex::escape(seg.trim()))
                        .collect();
                    out.push_str("(?:");
                    out.push_str(&parts.join("|"));
                    out.push(')');
                    i += rel_end + 2;
                } else {
                    out.push_str("\\{");
                    i += 1;
                }
            }
            '[' => {
                if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == ']') {
                    let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                    if let Some(rest) = inner.strip_prefix('!') {
                        out.push_str("[^");
                        out.push_str(rest);
                        out.push(']');
                    } else {
                        out.push('[');
                        out.push_str(&inner);
                        out.push(']');
                    }
                    i += rel_end + 2;
                } else {
                    out.push_str("\\[");
                    i += 1;
                }
            }
            c => {
                let mut buf = [0u8; 4];
                out.push_str(&regex::escape(c.encode_utf8(&mut buf)));
                i += 1;
            }
        }
    }
    out.push('$');
    let re = RegexBuilder::new(&out)
        .size_limit(GREP_REGEX_SIZE_LIMIT)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|e| FileError::bad_request(format!("glob 模式不合法: {e}")))?;
    Ok(GlobMatcher { re, has_slash })
}

fn build_compact_diff(path: &str, before: &str, after: &str) -> String {
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix
        && new_end > prefix
        && old_lines[old_end - 1] == new_lines[new_end - 1]
    {
        old_end -= 1;
        new_end -= 1;
    }

    let ctx_start = prefix.saturating_sub(2);
    let ctx_after_end = (old_end + 2).min(old_lines.len());
    let mut out = String::new();
    out.push_str(&format!("--- {path}\n+++ {path}\n"));
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        ctx_after_end.saturating_sub(ctx_start),
        ctx_start + 1,
        (new_end + (ctx_after_end - old_end)).saturating_sub(ctx_start)
    ));
    for line in &old_lines[ctx_start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in old_lines[prefix..old_end].iter().take(40) {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    if old_end.saturating_sub(prefix) > 40 {
        out.push_str("... (更多删除行已省略)\n");
    }
    for line in new_lines[prefix..new_end].iter().take(40) {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    if new_end.saturating_sub(prefix) > 40 {
        out.push_str("... (更多新增行已省略)\n");
    }
    for line in &old_lines[old_end..ctx_after_end] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    clip_utf8_bytes(&out, 8192).to_owned()
}

fn list_computer_roots() -> FileListResponse {
    let mut entries = Vec::new();
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            let p = Path::new(&drive);
            if p.exists() {
                entries.push(FileEntry {
                    name: format!("{}:", letter as char),
                    path: drive,
                    is_dir: true,
                    size: 0,
                    modified_at: None,
                    protected: true,
                });
            }
        }
    }
    #[cfg(not(windows))]
    {
        entries.push(FileEntry {
            name: "/".to_owned(),
            path: "/".to_owned(),
            is_dir: true,
            size: 0,
            modified_at: None,
            protected: true,
        });
    }
    FileListResponse {
        path: COMPUTER_VIRTUAL_ROOT.to_owned(),
        parent: None,
        entries,
    }
}

fn clean_display_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

fn normalize_clean_path(path: &Path) -> PathBuf {
    PathBuf::from(clean_display_path(path))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_path_within(path: &Path, base: &Path) -> bool {
    if cfg!(windows) {
        let p = clean_display_path(path).to_lowercase();
        let b = clean_display_path(base).to_lowercase();
        p == b || p.starts_with(&format!("{}\\", b.trim_end_matches('\\')))
    } else {
        path.starts_with(base)
    }
}

fn paths_equal_case_aware(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        clean_display_path(a).eq_ignore_ascii_case(&clean_display_path(b))
    } else {
        a == b
    }
}

pub fn is_protected_system_path(path: &Path) -> bool {
    let text = clean_display_path(path);
    if cfg!(windows) {
        let lower = text.trim_end_matches('\\').to_lowercase();
        // 拒绝盘符根目录（如 "c:"）
        if lower.len() == 2 && lower.ends_with(':') {
            return true;
        }
        WINDOWS_PROTECTED_PREFIXES.iter().any(|prefix| {
            lower == *prefix || lower.starts_with(&format!("{prefix}\\"))
        })
    } else {
        let trimmed = if text == "/" {
            "/"
        } else {
            text.trim_end_matches('/')
        };
        POSIX_PROTECTED_PATHS.iter().any(|p| {
            trimmed == *p || (*p != "/" && trimmed.starts_with(&format!("{p}/")))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supports_sandboxed_upload_list_mkdir_and_delete() {
        let root = std::env::temp_dir().join(format!("pzagent-fs-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let svc = FileService::new(root.clone(), false);

        let sub = svc.create_dir("logs/sub").await.unwrap();
        assert!(Path::new(&sub).is_dir());

        let up = svc
            .save_upload_bytes(Some("logs/sub"), "hello.txt", true, b"hello pzagent")
            .await
            .unwrap();
        assert_eq!(up.size, 13);

        let listed = svc.list_dir(Some("logs/sub")).await.unwrap();
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(listed.entries[0].name, "hello.txt");

        // 沙箱模式下拒绝越权访问父目录
        let parent_attempt = svc.resolve_path(Some(".."), false);
        assert!(parent_attempt.is_err());

        // 受保护路径删除拦截
        #[cfg(windows)]
        assert!(is_protected_system_path(Path::new(r"C:\Windows\System32")));
        #[cfg(not(windows))]
        assert!(is_protected_system_path(Path::new("/etc")));

        let roots = svc.list_roots();
        assert!(!roots.allow_full_disk);
        assert_eq!(roots.roots.len(), 1);

        let renamed = svc
            .rename_path(&FileRenameRequest {
                path: "logs/sub/hello.txt".to_owned(),
                new_name: Some("renamed.txt".to_owned()),
                target_path: None,
                overwrite: false,
            })
            .await
            .unwrap();
        assert!(Path::new(&renamed.new_path).exists());
        assert!(!Path::new(&up.path).exists());

        svc.delete_path("logs/sub/renamed.txt").await.unwrap();
        assert!(!Path::new(&renamed.new_path).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn supports_paginated_text_read_gb18030_write_and_atomic_edit() {
        let root = std::env::temp_dir().join(format!("pzagent-text-ops-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let svc = FileService::new(root.clone(), false);

        // 1) 原子写文本并验证分页与 tail 读取
        let w = svc
            .write_text_file(&FileWriteRequest {
                path: "diag/app.log".into(),
                content: "line1\nline2\nline3\nline4\nline5".into(),
                overwrite: true,
                create_parents: true,
            })
            .await
            .unwrap();
        assert!(w.created);

        let page = svc
            .read_text_slice(&FileReadRequest {
                path: "diag/app.log".into(),
                offset_line: Some(2),
                limit_lines: Some(2),
                tail_lines: None,
                max_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(page.start_line, 2);
        assert_eq!(page.end_line, 3);
        assert_eq!(page.total_lines, 5);
        assert!(page.truncated);
        assert_eq!(page.content, "line2\nline3");

        let tail = svc
            .read_text_slice(&FileReadRequest {
                path: "diag/app.log".into(),
                offset_line: None,
                limit_lines: None,
                tail_lines: Some(2),
                max_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(tail.start_line, 4);
        assert_eq!(tail.end_line, 5);
        assert_eq!(tail.content, "line4\nline5");

        // 2) dry_run 生成 diff 但不改文件，正式 edit 原子替换
        let dry = svc
            .edit_text_file(&FileEditRequest {
                path: "diag/app.log".into(),
                old_text: "line3".into(),
                new_text: "line3-fixed".into(),
                replace_all: false,
                dry_run: true,
            })
            .await
            .unwrap();
        assert!(dry.dry_run);
        assert!(dry.diff_preview.contains("-line3"));
        assert!(dry.diff_preview.contains("+line3-fixed"));
        let still_old = std::fs::read_to_string(root.join("diag/app.log")).unwrap();
        assert!(still_old.contains("line3\n"));

        let applied = svc
            .edit_text_file(&FileEditRequest {
                path: "diag/app.log".into(),
                old_text: "line3".into(),
                new_text: "line3-fixed".into(),
                replace_all: false,
                dry_run: false,
            })
            .await
            .unwrap();
        assert_eq!(applied.replacements, 1);
        let updated = std::fs::read_to_string(root.join("diag/app.log")).unwrap();
        assert!(updated.contains("line3-fixed"));

        // 3) GB18030 中文日志读取与二进制文件识别
        let (gbk_bytes, _, _) = encoding_rs::GB18030.encode("第一行测试日志\n第二行报错");
        std::fs::write(root.join("diag/gbk.log"), gbk_bytes.as_ref()).unwrap();
        let gbk_read = svc
            .read_text_slice(&FileReadRequest {
                path: "diag/gbk.log".into(),
                offset_line: None,
                limit_lines: None,
                tail_lines: None,
                max_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(gbk_read.encoding, "gb18030");
        assert!(gbk_read.content.contains("第一行测试日志"));

        std::fs::write(root.join("diag/bin.dat"), b"\x89PNG\x00\x01\x02").unwrap();
        let bin_read = svc
            .read_text_slice(&FileReadRequest {
                path: "diag/bin.dat".into(),
                offset_line: None,
                limit_lines: None,
                tail_lines: None,
                max_bytes: None,
            })
            .await
            .unwrap();
        assert!(bin_read.is_binary);
        assert!(bin_read.content.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn supports_recursive_glob_and_grep_with_gb18030_and_binary_skip() {
        let root = std::env::temp_dir().join(format!("pzagent-search-ops-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("runs/t1/logs")).unwrap();
        std::fs::create_dir_all(root.join("runs/t2")).unwrap();
        std::fs::write(
            root.join("runs/t1/logs/pytest.log"),
            "step1 ok\nstep2 [ERROR] TimeoutError on node-1\nstep3 cleanup\n",
        )
        .unwrap();
        let (gbk_bytes, _, _) =
            encoding_rs::GB18030.encode("第一行正常\n第二行 [ERROR] 连接超时失败\n第三行退出\n");
        std::fs::write(root.join("runs/t2/agent.log"), gbk_bytes.as_ref()).unwrap();
        std::fs::write(root.join("runs/t2/result.json"), r#"{"status":"failed"}"#).unwrap();
        std::fs::write(root.join("runs/t2/dump.bin"), b"\x00\x01[ERROR] binary").unwrap();

        let svc = FileService::new(root.clone(), false);

        // 1) 递归 glob 匹配 **/*.log
        let globbed = svc
            .glob_files(&FileGlobRequest {
                path: None,
                pattern: "**/*.log".into(),
                include_dirs: None,
                case_insensitive: Some(true),
                max_depth: None,
                limit: Some(10),
                sort: Some("path".into()),
            })
            .await
            .unwrap();
        assert_eq!(globbed.total_matched, 2);
        let rels: Vec<&str> = globbed.entries.iter().map(|e| e.relative_path.as_str()).collect();
        assert_eq!(rels, vec!["runs/t1/logs/pytest.log", "runs/t2/agent.log"]);

        // 沙箱模式拒绝越权 glob
        assert!(svc
            .glob_files(&FileGlobRequest {
                path: Some("..".into()),
                pattern: "*".into(),
                include_dirs: None,
                case_insensitive: None,
                max_depth: None,
                limit: None,
                sort: None,
            })
            .await
            .is_err());

        // 2) 目录 grep + glob 过滤 + 字面量 [ERROR] + GB18030 + 跳过二进制
        let grepped = svc
            .grep_files(&FileGrepRequest {
                path: Some("runs".into()),
                pattern: "[ERROR]".into(),
                glob: None,
                is_regex: Some(false),
                case_insensitive: Some(true),
                context_lines: Some(1),
                max_matches: Some(10),
                max_files: None,
                max_depth: None,
                max_file_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(grepped.total_matches, 2);
        assert_eq!(grepped.files_matched, 2);
        assert_eq!(grepped.files_skipped_binary, 1);
        assert!(grepped.matches.iter().any(|m| m.text.contains("连接超时失败")));
        assert!(grepped
            .matches
            .iter()
            .any(|m| m.text.contains("TimeoutError") && m.before.len() == 1 && m.after.len() == 1));

        // 3) 单文件正则检索
        let single = svc
            .grep_files(&FileGrepRequest {
                path: Some("runs/t1/logs/pytest.log".into()),
                pattern: "TimeoutError|ConnectionRefused".into(),
                glob: None,
                is_regex: Some(true),
                case_insensitive: Some(false),
                context_lines: Some(0),
                max_matches: Some(10),
                max_files: None,
                max_depth: None,
                max_file_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(single.total_matches, 1);
        assert_eq!(single.matches[0].line, 2);

        let _ = std::fs::remove_dir_all(&root);
    }
}
