use crate::config::MonitoringConfig;
use crate::error::{ClientError, ClientResult};
use dashmap::DashMap;
use metrics::{counter, gauge, histogram, register_counter, register_gauge, register_histogram};
use metrics_exporter_prometheus::PrometheusBuilder;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

#[derive(Debug, Clone)]
pub struct PerformanceMetrics {
    pub request_count: u64,
    pub success_count: u64,
    pub error_count: u64,
    pub total_response_time: Duration,
    pub min_response_time: Duration,
    pub max_response_time: Duration,
    pub last_request_time: Option<Instant>,
    pub throughput_1min: f64,
    pub throughput_5min: f64,
    pub throughput_15min: f64,
}

#[derive(Debug, Clone)]
pub struct EndpointMetrics {
    pub endpoint: String,
    pub metrics: PerformanceMetrics,
    pub error_rates: DashMap<String, u64>,
    pub response_time_percentiles: ResponseTimePercentiles,
}

#[derive(Debug, Clone)]
pub struct ResponseTimePercentiles {
    pub p50: Duration,
    pub p90: Duration,
    pub p95: Duration,
    pub p99: Duration,
}

#[derive(Debug)]
pub struct MonitoringService {
    config: MonitoringConfig,
    global_metrics: Arc<RwLock<PerformanceMetrics>>,
    endpoint_metrics: Arc<DashMap<String, EndpointMetrics>>,
    request_history: Arc<RwLock<Vec<RequestRecord>>>,
    start_time: Instant,
}

#[derive(Debug, Clone)]
pub struct RequestRecord {
    pub timestamp: Instant,
    pub endpoint: String,
    pub response_time: Duration,
    pub success: bool,
    pub error_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HealthStatus {
    pub healthy: bool,
    pub uptime: Duration,
    pub total_requests: u64,
    pub success_rate: f64,
    pub average_response_time: Duration,
    pub active_connections: u32,
    pub error_rate_1min: f64,
    pub throughput_1min: f64,
    pub issues: Vec<String>,
}

impl MonitoringService {
    pub fn new(config: MonitoringConfig) -> ClientResult<Self> {
        if config.prometheus_enabled {
            Self::setup_prometheus(&config)?;
        }

        Ok(Self {
            config,
            global_metrics: Arc::new(RwLock::new(PerformanceMetrics::new())),
            endpoint_metrics: Arc::new(DashMap::new()),
            request_history: Arc::new(RwLock::new(Vec::new())),
            start_time: Instant::now(),
        })
    }

    fn setup_prometheus(config: &MonitoringConfig) -> ClientResult<()> {
        let builder = PrometheusBuilder::new()
            .listen_address(config.prometheus_address.parse()
                .map_err(|e| ClientError::Configuration(format!("Invalid prometheus address: {}", e)))?);

        builder.install()
            .map_err(|e| ClientError::Monitoring(format!("Failed to setup Prometheus: {}", e)))?;

        register_counter!("qf_registry_requests_total", "Total number of requests");
        register_counter!("qf_registry_errors_total", "Total number of errors");
        register_histogram!("qf_registry_request_duration_seconds", "Request duration in seconds");
        register_gauge!("qf_registry_active_connections", "Number of active connections");
        register_gauge!("qf_registry_success_rate", "Success rate percentage");
        register_gauge!("qf_registry_throughput_rps", "Requests per second");

        info!("Prometheus metrics server started on {}", config.prometheus_address);
        Ok(())
    }

    pub async fn record_request(&self, endpoint: &str, response_time: Duration, success: bool, error_type: Option<String>) {
        let record = RequestRecord {
            timestamp: Instant::now(),
            endpoint: endpoint.to_string(),
            response_time,
            success,
            error_type: error_type.clone(),
        };

        self.update_global_metrics(response_time, success).await;
        self.update_endpoint_metrics(endpoint, response_time, success, error_type).await;
        self.record_request_history(record).await;
        self.update_prometheus_metrics(endpoint, response_time, success);

        if self.config.detailed_logging {
            if success {
                debug!("Request to {} completed in {:?}", endpoint, response_time);
            } else {
                warn!("Request to {} failed in {:?}: {:?}", endpoint, response_time, error_type);
            }
        }
    }

    async fn update_global_metrics(&self, response_time: Duration, success: bool) {
        let mut metrics = self.global_metrics.write().await;
        metrics.request_count += 1;
        
        if success {
            metrics.success_count += 1;
        } else {
            metrics.error_count += 1;
        }

        metrics.total_response_time += response_time;
        
        if metrics.min_response_time == Duration::ZERO || response_time < metrics.min_response_time {
            metrics.min_response_time = response_time;
        }
        
        if response_time > metrics.max_response_time {
            metrics.max_response_time = response_time;
        }

        metrics.last_request_time = Some(Instant::now());
        
        self.calculate_throughput(&mut metrics).await;
    }

    async fn update_endpoint_metrics(&self, endpoint: &str, response_time: Duration, success: bool, error_type: Option<String>) {
        let mut endpoint_metrics = self.endpoint_metrics.entry(endpoint.to_string())
            .or_insert_with(|| EndpointMetrics::new(endpoint.to_string()));

        endpoint_metrics.metrics.request_count += 1;
        
        if success {
            endpoint_metrics.metrics.success_count += 1;
        } else {
            endpoint_metrics.metrics.error_count += 1;
            
            if let Some(error) = error_type {
                *endpoint_metrics.error_rates.entry(error).or_insert(0) += 1;
            }
        }

        endpoint_metrics.metrics.total_response_time += response_time;
        
        if endpoint_metrics.metrics.min_response_time == Duration::ZERO || response_time < endpoint_metrics.metrics.min_response_time {
            endpoint_metrics.metrics.min_response_time = response_time;
        }
        
        if response_time > endpoint_metrics.metrics.max_response_time {
            endpoint_metrics.metrics.max_response_time = response_time;
        }

        endpoint_metrics.metrics.last_request_time = Some(Instant::now());
    }

    async fn record_request_history(&self, record: RequestRecord) {
        let mut history = self.request_history.write().await;
        history.push(record);

        if history.len() > self.config.max_history_size {
            history.drain(0..history.len() - self.config.max_history_size);
        }
    }

    fn update_prometheus_metrics(&self, endpoint: &str, response_time: Duration, success: bool) {
        if !self.config.prometheus_enabled {
            return;
        }

        counter!("qf_registry_requests_total", 1, "endpoint" => endpoint.to_string());
        
        if !success {
            counter!("qf_registry_errors_total", 1, "endpoint" => endpoint.to_string());
        }

        histogram!("qf_registry_request_duration_seconds", response_time.as_secs_f64(), "endpoint" => endpoint.to_string());
    }

    async fn calculate_throughput(&self, metrics: &mut PerformanceMetrics) {
        let history = self.request_history.read().await;
        let now = Instant::now();

        let requests_1min = history.iter()
            .filter(|r| now.duration_since(r.timestamp) <= Duration::from_secs(60))
            .count() as f64;
        metrics.throughput_1min = requests_1min / 60.0;

        let requests_5min = history.iter()
            .filter(|r| now.duration_since(r.timestamp) <= Duration::from_secs(300))
            .count() as f64;
        metrics.throughput_5min = requests_5min / 300.0;

        let requests_15min = history.iter()
            .filter(|r| now.duration_since(r.timestamp) <= Duration::from_secs(900))
            .count() as f64;
        metrics.throughput_15min = requests_15min / 900.0;
    }

    pub async fn get_health_status(&self) -> HealthStatus {
        let global_metrics = self.global_metrics.read().await;
        let history = self.request_history.read().await;
        let now = Instant::now();

        let success_rate = if global_metrics.request_count > 0 {
            (global_metrics.success_count as f64) / (global_metrics.request_count as f64) * 100.0
        } else {
            100.0
        };

        let average_response_time = if global_metrics.request_count > 0 {
            global_metrics.total_response_time / global_metrics.request_count as u32
        } else {
            Duration::ZERO
        };

        let errors_1min = history.iter()
            .filter(|r| now.duration_since(r.timestamp) <= Duration::from_secs(60) && !r.success)
            .count() as f64;
        
        let total_1min = history.iter()
            .filter(|r| now.duration_since(r.timestamp) <= Duration::from_secs(60))
            .count() as f64;

        let error_rate_1min = if total_1min > 0.0 {
            (errors_1min / total_1min) * 100.0
        } else {
            0.0
        };

        let mut issues = Vec::new();

        if success_rate < self.config.health_check_thresholds.min_success_rate {
            issues.push(format!("Low success rate: {:.2}%", success_rate));
        }

        if average_response_time > self.config.health_check_thresholds.max_response_time {
            issues.push(format!("High response time: {:?}", average_response_time));
        }

        if error_rate_1min > self.config.health_check_thresholds.max_error_rate {
            issues.push(format!("High error rate: {:.2}%", error_rate_1min));
        }

        if global_metrics.throughput_1min < self.config.health_check_thresholds.min_throughput {
            issues.push(format!("Low throughput: {:.2} RPS", global_metrics.throughput_1min));
        }

        let healthy = issues.is_empty();

        HealthStatus {
            healthy,
            uptime: self.start_time.elapsed(),
            total_requests: global_metrics.request_count,
            success_rate,
            average_response_time,
            active_connections: self.get_active_connections_count(),
            error_rate_1min,
            throughput_1min: global_metrics.throughput_1min,
            issues,
        }
    }

    pub async fn get_global_metrics(&self) -> PerformanceMetrics {
        self.global_metrics.read().await.clone()
    }

    pub fn get_endpoint_metrics(&self, endpoint: &str) -> Option<EndpointMetrics> {
        self.endpoint_metrics.get(endpoint).map(|m| m.clone())
    }

    pub fn get_all_endpoint_metrics(&self) -> Vec<EndpointMetrics> {
        self.endpoint_metrics.iter().map(|entry| entry.value().clone()).collect()
    }

    pub async fn calculate_percentiles(&self, endpoint: Option<&str>) -> ResponseTimePercentiles {
        let history = self.request_history.read().await;
        
        let mut response_times: Vec<Duration> = if let Some(ep) = endpoint {
            history.iter()
                .filter(|r| r.endpoint == ep)
                .map(|r| r.response_time)
                .collect()
        } else {
            history.iter().map(|r| r.response_time).collect()
        };

        if response_times.is_empty() {
            return ResponseTimePercentiles::default();
        }

        response_times.sort();

        let len = response_times.len();
        ResponseTimePercentiles {
            p50: response_times[len * 50 / 100],
            p90: response_times[len * 90 / 100],
            p95: response_times[len * 95 / 100],
            p99: response_times[len * 99 / 100],
        }
    }

    fn get_active_connections_count(&self) -> u32 {
        0
    }

    pub async fn reset_metrics(&self) {
        let mut global_metrics = self.global_metrics.write().await;
        *global_metrics = PerformanceMetrics::new();
        
        self.endpoint_metrics.clear();
        
        let mut history = self.request_history.write().await;
        history.clear();

        info!("Monitoring metrics reset");
    }

    pub async fn export_metrics(&self) -> ClientResult<String> {
        let global_metrics = self.get_global_metrics().await;
        let health_status = self.get_health_status().await;
        let endpoint_metrics = self.get_all_endpoint_metrics();

        let export = serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "uptime_seconds": health_status.uptime.as_secs(),
            "global_metrics": {
                "total_requests": global_metrics.request_count,
                "success_count": global_metrics.success_count,
                "error_count": global_metrics.error_count,
                "success_rate": health_status.success_rate,
                "average_response_time_ms": health_status.average_response_time.as_millis(),
                "min_response_time_ms": global_metrics.min_response_time.as_millis(),
                "max_response_time_ms": global_metrics.max_response_time.as_millis(),
                "throughput_1min": global_metrics.throughput_1min,
                "throughput_5min": global_metrics.throughput_5min,
                "throughput_15min": global_metrics.throughput_15min,
            },
            "health_status": {
                "healthy": health_status.healthy,
                "issues": health_status.issues,
                "error_rate_1min": health_status.error_rate_1min,
            },
            "endpoint_metrics": endpoint_metrics.iter().map(|em| {
                serde_json::json!({
                    "endpoint": em.endpoint,
                    "request_count": em.metrics.request_count,
                    "success_count": em.metrics.success_count,
                    "error_count": em.metrics.error_count,
                    "success_rate": if em.metrics.request_count > 0 {
                        (em.metrics.success_count as f64 / em.metrics.request_count as f64) * 100.0
                    } else { 100.0 },
                    "average_response_time_ms": if em.metrics.request_count > 0 {
                        em.metrics.total_response_time.as_millis() / em.metrics.request_count as u128
                    } else { 0 },
                })
            }).collect::<Vec<_>>(),
        });

        serde_json::to_string_pretty(&export)
            .map_err(|e| ClientError::Serialization(format!("Failed to export metrics: {}", e)))
    }
}

impl PerformanceMetrics {
    pub fn new() -> Self {
        Self {
            request_count: 0,
            success_count: 0,
            error_count: 0,
            total_response_time: Duration::ZERO,
            min_response_time: Duration::ZERO,
            max_response_time: Duration::ZERO,
            last_request_time: None,
            throughput_1min: 0.0,
            throughput_5min: 0.0,
            throughput_15min: 0.0,
        }
    }

    pub fn success_rate(&self) -> f64 {
        if self.request_count == 0 {
            100.0
        } else {
            (self.success_count as f64 / self.request_count as f64) * 100.0
        }
    }

    pub fn average_response_time(&self) -> Duration {
        if self.request_count == 0 {
            Duration::ZERO
        } else {
            self.total_response_time / self.request_count as u32
        }
    }
}

impl EndpointMetrics {
    pub fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            metrics: PerformanceMetrics::new(),
            error_rates: DashMap::new(),
            response_time_percentiles: ResponseTimePercentiles::default(),
        }
    }
}

impl Default for ResponseTimePercentiles {
    fn default() -> Self {
        Self {
            p50: Duration::ZERO,
            p90: Duration::ZERO,
            p95: Duration::ZERO,
            p99: Duration::ZERO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HealthCheckThresholds;

    fn test_monitoring_config() -> MonitoringConfig {
        MonitoringConfig {
            prometheus_enabled: false,
            prometheus_address: "127.0.0.1:9090".to_string(),
            detailed_logging: true,
            max_history_size: 1000,
            health_check_thresholds: HealthCheckThresholds {
                min_success_rate: 95.0,
                max_response_time: Duration::from_millis(1000),
                max_error_rate: 5.0,
                min_throughput: 1.0,
            },
        }
    }

    #[tokio::test]
    async fn test_monitoring_basic() {
        let config = test_monitoring_config();
        let monitoring = MonitoringService::new(config).unwrap();

        monitoring.record_request("test", Duration::from_millis(100), true, None).await;

        let metrics = monitoring.get_global_metrics().await;
        assert_eq!(metrics.request_count, 1);
        assert_eq!(metrics.success_count, 1);
        assert_eq!(metrics.error_count, 0);
    }

    #[tokio::test]
    async fn test_health_status() {
        let config = test_monitoring_config();
        let monitoring = MonitoringService::new(config).unwrap();

        monitoring.record_request("test", Duration::from_millis(100), true, None).await;
        monitoring.record_request("test", Duration::from_millis(200), false, Some("timeout".to_string())).await;

        let health = monitoring.get_health_status().await;
        assert_eq!(health.total_requests, 2);
        assert_eq!(health.success_rate, 50.0);
    }
}
