use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::Client;

use crate::protocol::{
    ExecutionLifecycleRequest, LogBatchAckResponse, LogBatchRequest, MachineHeartbeatRequest,
    MachineHeartbeatResponse, MachineRegisterRequest, MachineRegisterResponse, SimpleAckResponse,
};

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
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await?
            .error_for_status()?
            .json::<MachineRegisterResponse>()
            .await?;
        Ok(resp)
    }

    pub async fn heartbeat(
        &self,
        req: &MachineHeartbeatRequest,
    ) -> Result<MachineHeartbeatResponse> {
        let url = format!("{}/api/v1/agent/machines/heartbeat", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await?
            .error_for_status()?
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
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await?
            .error_for_status()?
            .json::<SimpleAckResponse>()
            .await?;
        Ok(resp)
    }

    pub async fn upload_log_batch(&self, req: &LogBatchRequest) -> Result<LogBatchAckResponse> {
        let url = format!("{}/api/v1/agent/logs/batch", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await?
            .error_for_status()?
            .json::<LogBatchAckResponse>()
            .await?;
        Ok(resp)
    }
}
