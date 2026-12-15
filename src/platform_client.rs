use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use reqwest::{Client, Response};

use crate::protocol::{
    ExecutionLifecycleRequest, LogBatchAckResponse, LogBatchRequest, MachineHeartbeatRequest,
    MachineHeartbeatResponse, MachineRegisterRequest, MachineRegisterResponse, SimpleAckResponse,
};

async fn ensure_success(resp: Response) -> Result<Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let detail = body.trim();
    if detail.is_empty() {
        Err(anyhow!("HTTP {status}"))
    } else {
        let preview: String = detail.chars().take(512).collect();
        Err(anyhow!("HTTP {status}: {preview}"))
    }
}

/// 面向 TestX 平台的出向 HTTP 客户端（强制使用 `rustls-tls`）。
#[derive(Clone)]
pub struct PlatformClient {
    base_url: String,
    http: Client,
}

impl PlatformClient {
    pub fn new(base_url: String) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("初始化 reqwest HTTP 客户端失败")?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            http,
        })
    }

    pub async fn register(&self, req: &MachineRegisterRequest) -> Result<MachineRegisterResponse> {
        let url = format!("{}/api/v1/agent/machines/register", self.base_url);
        let resp = ensure_success(self.http.post(&url).json(req).send().await?)
            .await?
            .json::<MachineRegisterResponse>()
            .await?;
        Ok(resp)
    }

    pub async fn heartbeat(
        &self,
        req: &MachineHeartbeatRequest,
    ) -> Result<MachineHeartbeatResponse> {
        let url = format!("{}/api/v1/agent/machines/heartbeat", self.base_url);
        let resp = ensure_success(self.http.post(&url).json(req).send().await?)
            .await?
            .json::<MachineHeartbeatResponse>()
            .await?;
        Ok(resp)
    }

    pub async fn report_lifecycle(
        &self,
        execution_id: &str,
        req: &ExecutionLifecycleRequest,
    ) -> Result<SimpleAckResponse> {
        let url = format!(
            "{}/api/v1/agent/executions/{}/lifecycle",
            self.base_url, execution_id
        );
        let resp = ensure_success(self.http.post(&url).json(req).send().await?)
            .await?
            .json::<SimpleAckResponse>()
            .await?;
        Ok(resp)
    }

    pub async fn upload_log_batch(&self, req: &LogBatchRequest) -> Result<LogBatchAckResponse> {
        let url = format!("{}/api/v1/agent/logs/batch", self.base_url);
        let resp = ensure_success(self.http.post(&url).json(req).send().await?)
            .await?
            .json::<LogBatchAckResponse>()
            .await?;
        Ok(resp)
    }
}
