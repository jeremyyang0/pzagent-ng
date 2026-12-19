//! 受控流式文件管理服务（支持工作区/全盘目录浏览、流式下载、原子分块上传、建目录与安全删除）。

use std::path::{Component, Path, PathBuf};

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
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
}
