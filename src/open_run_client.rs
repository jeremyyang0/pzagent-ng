use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{Client, StatusCode};

use crate::protocol::{
    BatchClaimRequest, BatchClaimResponse, BatchHeartbeatRequest, BatchHeartbeatResponse,
    BatchReleaseRequest, BatchSettleRequest, BatchSettleResponse,
};

/// `batch_worker` 模式下 PZAgent 调用平台 Open Run CaseQueue 接口的轻量客户端。
#[derive(Clone)]
pub struct OpenRunClient {
    base_url: String,
    run_token: String,
    http: Client,
}

#[derive(Debug)]
pub enum ClaimCallOutcome {
    Response(BatchClaimResponse),
    /// 平台返回 409/401，表明 run_token 已被吊销或任务已终态，Worker 应立刻停止认领。
    TokenRevoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardUploadOutcome {
    Uploaded,
    /// 平台返回 409/401，表明 run_token 已被吊销或任务已终态，停止后续分片重试。
    TokenRevoked,
}

impl OpenRunClient {
    pub fn new(base_url: String, run_token: String) -> Result<Self> {
        let http = Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .context("初始化 OpenRunClient 失败")?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            run_token,
            http,
        })
    }

    pub async fn claim_batch(
        &self,
        task_id: &str,
        req: &BatchClaimRequest,
    ) -> Result<ClaimCallOutcome> {
        let url = format!("{}/runs/{}/batches:claim", self.base_url, task_id);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.run_token)
            .json(req)
            .send()
            .await?;

        if matches!(resp.status(), StatusCode::CONFLICT | StatusCode::UNAUTHORIZED) {
            return Ok(ClaimCallOutcome::TokenRevoked);
        }
        let body = resp
            .error_for_status()?
            .json::<BatchClaimResponse>()
            .await?;
        Ok(ClaimCallOutcome::Response(body))
    }

    pub async fn heartbeat_batch(
        &self,
        task_id: &str,
        batch_id: &str,
        req: &BatchHeartbeatRequest,
    ) -> Result<BatchHeartbeatResponse> {
        let url = format!(
            "{}/runs/{}/batches/{}/heartbeat",
            self.base_url, task_id, batch_id
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.run_token)
            .json(req)
            .send()
            .await?;

        if matches!(resp.status(), StatusCode::CONFLICT | StatusCode::UNAUTHORIZED) {
            return Ok(BatchHeartbeatResponse {
                batch_id: batch_id.to_owned(),
                lease_expires_at: None,
                revoked: true,
                revoke_reason: Some("task_terminal".to_owned()),
                revoke_message: Some("run_token 已吊销或任务已终态".to_owned()),
            });
        }
        let body = resp
            .error_for_status()?
            .json::<BatchHeartbeatResponse>()
            .await?;
        Ok(body)
    }

    pub async fn settle_batch(
        &self,
        task_id: &str,
        batch_id: &str,
        req: &BatchSettleRequest,
    ) -> Result<BatchSettleResponse> {
        let url = format!(
            "{}/runs/{}/batches/{}/settle",
            self.base_url, task_id, batch_id
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.run_token)
            .json(req)
            .send()
            .await?;

        if matches!(resp.status(), StatusCode::CONFLICT | StatusCode::UNAUTHORIZED) {
            return Ok(BatchSettleResponse {
                batch_id: batch_id.to_owned(),
                ..Default::default()
            });
        }
        let body = resp
            .error_for_status()?
            .json::<BatchSettleResponse>()
            .await?;
        Ok(body)
    }

    pub async fn release_batch(
        &self,
        task_id: &str,
        batch_id: &str,
        reason: &str,
    ) -> Result<()> {
        let url = format!(
            "{}/runs/{}/batches/{}/release",
            self.base_url, task_id, batch_id
        );
        let _ = self
            .http
            .post(&url)
            .bearer_auth(&self.run_token)
            .json(&BatchReleaseRequest {
                reason: Some(reason.to_owned()),
                only_unfinished: true,
            })
            .send()
            .await?;
        Ok(())
    }

    /// 将打包后的产物分片上传至 Open Run `POST /runs/{task_id}/shards`（使用 300s 长超时适配大附件）。
    pub async fn upload_shard(
        &self,
        task_id: &str,
        kind: &str,
        shard_name: &str,
        batch_id: Option<&str>,
        zip_bytes: Vec<u8>,
    ) -> Result<ShardUploadOutcome> {
        let url = format!("{}/runs/{}/shards", self.base_url, task_id);
        let mut form = reqwest::multipart::Form::new()
            .text("kind", kind.to_owned())
            .text("shard_name", shard_name.to_owned());
        if let Some(bid) = batch_id.filter(|s| !s.trim().is_empty()) {
            form = form.text("batch_id", bid.to_owned());
        }
        let part = reqwest::multipart::Part::bytes(zip_bytes)
            .file_name(shard_name.to_owned())
            .mime_str("application/zip")
            .context("构造分片 multipart 文件字段失败")?;
        form = form.part("file", part);

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.run_token)
            .timeout(Duration::from_secs(300))
            .multipart(form)
            .send()
            .await?;

        if matches!(resp.status(), StatusCode::CONFLICT | StatusCode::UNAUTHORIZED) {
            return Ok(ShardUploadOutcome::TokenRevoked);
        }
        resp.error_for_status()?;
        Ok(ShardUploadOutcome::Uploaded)
    }
}
