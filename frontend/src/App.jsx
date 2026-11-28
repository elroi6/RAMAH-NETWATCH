import { useEffect, useState } from "react";
import "./App.css";

const navigation = [
  { label: "Overview", icon: "◫", active: true },
  { label: "Devices", icon: "▦" },
  { label: "Alerts", icon: "⚑" },
  { label: "Monitoring", icon: "⌁" },
  { label: "Discovery", icon: "⌕" },
];

function App() {
  const [health, setHealth] = useState(null);
  const [error, setError] = useState("");
  const [statistics, setStatistics] = useState(null);
  const [statisticsError, setStatisticsError] = useState("");
  const [devices, setDevices] = useState(null);
  const [devicesError, setDevicesError] = useState("");
  const [alerts, setAlerts] = useState(null);
  const [alertsError, setAlertsError] = useState("");
  const [alertActionError, setAlertActionError] = useState("");
  const [updatingAlertId, setUpdatingAlertId] = useState(null);

  useEffect(() => {
    let active = true;

    async function checkBackend() {
      try {
        const response = await fetch("/api/health");

        if (!response.ok) {
          throw new Error("Backend health check failed");
        }

        const data = await response.json();

        if (active) {
          setHealth(data);
          setError("");
        }
      } catch (err) {
        if (active) {
          setHealth(null);
          setError(err.message);
        }
      }
    }

    checkBackend();

    const interval = setInterval(checkBackend, 15000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    let active = true;

    async function fetchStatistics() {
      try {
        const response = await fetch("/api/alerts/statistics");

        if (!response.ok) {
          throw new Error("Unable to fetch alert statistics");
        }

        const data = await response.json();

        if (active) {
          setStatistics(data.statistics);
          setStatisticsError("");
        }
      } catch (err) {
        if (active) {
          setStatisticsError(err.message);
        }
      }
    }

    fetchStatistics();

    const interval = setInterval(fetchStatistics, 15000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    let active = true;

    async function fetchDevices() {
      try {
        const response = await fetch("/api/devices");

        if (!response.ok) {
          throw new Error("Unable to fetch network devices");
        }

        const data = await response.json();

        if (!data.success) {
          throw new Error("Device API returned an unsuccessful response");
        }

        if (active) {
          setDevices(data.devices);
          setDevicesError("");
        }
      } catch (err) {
        if (active) {
          setDevicesError(err.message);
        }
      }
    }

    fetchDevices();

    const interval = setInterval(fetchDevices, 15000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    let active = true;

    async function fetchAlerts() {
      try {
        const response = await fetch("/api/alerts?per_page=5");

        if (!response.ok) {
          throw new Error("Unable to fetch recent alerts");
        }

        const data = await response.json();

        if (!data.success) {
          throw new Error("Alert API returned an unsuccessful response");
        }

        if (active) {
          setAlerts(data.alerts);
          setAlertsError("");
        }
      } catch (err) {
        if (active) {
          setAlertsError(err.message);
        }
      }
    }

    fetchAlerts();

    const interval = setInterval(fetchAlerts, 15000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  async function handleAlertAction(alertId, action) {
    setUpdatingAlertId(alertId);
    setAlertActionError("");

    try {
      const response = await fetch(
        `/api/alerts/${alertId}/${action}`,
        { method: "PATCH" }
      );

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "Alert action failed");
      }

      setAlerts((current) =>
        current
          ? current.map((alert) =>
              alert.id === alertId ? data.alert : alert
            )
          : current
      );

      const statsResponse = await fetch("/api/alerts/statistics");

      if (statsResponse.ok) {
        const statsData = await statsResponse.json();

        if (statsData.success) {
          setStatistics(statsData.statistics);
        }
      }
    } catch (err) {
      setAlertActionError(err.message);
    } finally {
      setUpdatingAlertId(null);
    }
  }

  const backendOnline = Boolean(health);

  return (
    <main className="dashboard">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">R</div>
          <div>
            <h2>RAMAH<span>-NETWATCH</span></h2>
            <p>SECURITY PLATFORM</p>
          </div>
        </div>

        <div className="sidebar-label">WORKSPACE</div>

        <nav className="navigation">
          {navigation.map((item) => (
            <a
              href="#"
              key={item.label}
              className={`nav-item ${item.active ? "active" : ""}`}
              onClick={(event) => event.preventDefault()}
            >
              <span className="nav-icon">{item.icon}</span>
              <span>{item.label}</span>
              {item.active && <span className="active-marker" />}
            </a>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-status">
            <span className={`status-dot ${backendOnline ? "online" : "offline"}`} />
            <div>
              <strong>{backendOnline ? "System online" : "System offline"}</strong>
              <p>Backend connection</p>
            </div>
          </div>

          <div className="sidebar-footer">
            <span>RAMAH TECHNOLOGIES</span>
            <p>BUILD SMART. STAY SECURE.</p>
          </div>
        </div>
      </aside>

      <section className="main-content">
        <header className="topbar">
          <div>
            <p className="breadcrumb">WORKSPACE / OVERVIEW</p>
            <h1>Security Overview</h1>
          </div>

          <div className="topbar-right">
            <div className={`connection-badge ${backendOnline ? "connected" : "disconnected"}`}>
              <span className="status-dot" />
              {backendOnline ? "Backend Connected" : "Backend Disconnected"}
            </div>

            <div className="user-avatar">E</div>
          </div>
        </header>

        <div className="page-content">
          <section className="welcome-section">
            <div>
              <p className="eyebrow">NETWORK SECURITY CENTER</p>
              <h2>Monitor your network.</h2>
              <p className="welcome-description">
                Discover devices, monitor traffic, and investigate security threats.
              </p>
            </div>

            <div className="system-card">
              <span className="system-card-label">BACKEND STATUS</span>
              <div className="system-card-value">
                <span className={`status-dot ${backendOnline ? "online" : "offline"}`} />
                {backendOnline ? "Operational" : "Unavailable"}
              </div>
              <p>
                {backendOnline
                  ? health.message || "API connection established"
                  : error || "Waiting for backend connection"}
              </p>
            </div>
          </section>

          <section className="section">
            <div className="section-heading">
              <div>
                <h3>Network summary</h3>
                <p>Overview of your monitored environment</p>
              </div>
              <span className="live-label">
                <span className="status-dot online" />
                LIVE CONNECTION
              </span>
            </div>

            {statisticsError && (
              <p className="statistics-error">
                Alert statistics: {statisticsError}
              </p>
            )}

            <div className="stats-grid">
              <article className="stat-card">
                <div className="stat-top">
                  <span>NETWORK DEVICES</span>
                  <span className="stat-icon blue">▦</span>
                </div>
                <strong>{devices === null ? "--" : devices.length}</strong>
                <p>Discovered devices</p>
              </article>

              <article className="stat-card">
                <div className="stat-top">
                  <span>TOTAL ALERTS</span>
                  <span className="stat-icon orange">⚑</span>
                </div>
                <strong>{statistics ? statistics.total_alerts : "--"}</strong>
                <p>Recorded security events</p>
              </article>

              <article className="stat-card">
                <div className="stat-top">
                  <span>ACTIVE ALERTS</span>
                  <span className="stat-icon red">!</span>
                </div>
                <strong>{statistics
                  ? statistics.by_status.new + statistics.by_status.acknowledged
                  : "--"}</strong>
                <p>New and acknowledged</p>
              </article>

              <article className="stat-card">
                <div className="stat-top">
                  <span>CRITICAL ALERTS</span>
                  <span className="stat-icon purple">◆</span>
                </div>
                <strong>{statistics ? statistics.by_severity.CRITICAL : "--"}</strong>
                <p>Require investigation</p>
              </article>
            </div>
          </section>

          <section className="content-grid">
            <article className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Recent security alerts</h3>
                  <p>Latest detected network events</p>
                </div>
                <button className="text-button" disabled>View all →</button>
              </div>

              {alertsError && (
                <p className="statistics-error">
                  Recent alerts: {alertsError}
                </p>
              )}

              {alertActionError && (
                <p className="statistics-error">
                  Alert action: {alertActionError}
                </p>
              )}

              {alerts === null ? (
                <div className="empty-state">
                  <strong>Loading recent alerts...</strong>
                </div>
              ) : alerts.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-icon">⚑</div>
                  <strong>No security alerts recorded</strong>
                  <p>Detected security events will appear here.</p>
                </div>
              ) : (
                <div className="alert-list">
                  {alerts.map((alert) => (
                    <article className="alert-row" key={alert.id}>
                      <div className="alert-main">
                        <strong>{alert.alert_type.replaceAll("_", " ")}</strong>
                        <p>{alert.description}</p>
                        <span>
                          Source: {alert.source_ip || "Unknown"}
                          {alert.destination_ip
                            ? ` → ${alert.destination_ip}`
                            : ""}
                        </span>
                        <span>
                          {new Date(alert.last_detected).toLocaleString()}
                        </span>
                      </div>

                      <div className="alert-meta">
                        <span className={`alert-severity ${
                          alert.severity.toLowerCase()
                        }`}>
                          {alert.severity}
                        </span>

                        <span className="alert-status">
                          {alert.status}
                        </span>

                        {alert.status === "new" && (
                          <button
                            className="alert-action-button acknowledge"
                            disabled={updatingAlertId === alert.id}
                            onClick={() =>
                              handleAlertAction(alert.id, "acknowledge")
                            }
                          >
                            {updatingAlertId === alert.id
                              ? "Updating..."
                              : "Acknowledge"}
                          </button>
                        )}

                        {alert.status !== "resolved" && (
                          <button
                            className="alert-action-button resolve"
                            disabled={updatingAlertId === alert.id}
                            onClick={() =>
                              handleAlertAction(alert.id, "resolve")
                            }
                          >
                            Resolve
                          </button>
                        )}
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </article>

            <article className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Alert distribution</h3>
                  <p>Events grouped by severity</p>
                </div>
              </div>

              <div className="severity-list">
                {["Critical", "High", "Medium", "Low"].map((severity) => (
                  <div className="severity-row" key={severity}>
                    <span className={`severity-dot ${severity.toLowerCase()}`} />
                    <span>{severity}</span>
                    <strong>
                      {statistics
                        ? statistics.by_severity[severity.toUpperCase()]
                        : "--"}
                    </strong>
                  </div>
                ))}
              </div>
            </article>
          </section>

          <section className="panel inventory-panel">
            <div className="panel-heading">
              <div>
                <h3>Network device inventory</h3>
                <p>Devices discovered on your monitored network</p>
              </div>
              <button className="text-button" disabled>View devices →</button>
            </div>

            {devicesError && (
              <p className="statistics-error">
                Device inventory: {devicesError}
              </p>
            )}

            {devices === null ? (
              <div className="empty-state">
                <strong>Loading network devices...</strong>
              </div>
            ) : devices.length === 0 ? (
              <div className="empty-state">
                <div className="empty-icon">▦</div>
                <strong>No network devices discovered</strong>
                <p>Run network discovery to populate your inventory.</p>
              </div>
            ) : (
              <div className="device-list">
                {devices.map((device) => (
                  <article className="device-row" key={device.id}>
                    <div className="device-main">
                      <strong>
                        {device.hostname || "Unknown device"}
                      </strong>
                      <span>{device.ip_address}</span>
                    </div>

                    <div className="device-details">
                      <span>MAC: {device.mac_address || "Unknown"}</span>
                      <span>OS: {device.operating_system || "Unknown"}</span>
                      <span>
                        Open ports: {Array.isArray(device.open_ports)
                          ? device.open_ports.length
                          : 0}
                      </span>
                    </div>

                    <span className={`device-status ${String(
                      device.status || "unknown"
                    ).toLowerCase()}`}>
                      {device.status || "unknown"}
                    </span>
                  </article>
                ))}
              </div>
            )}
          </section>

          <footer className="dashboard-footer">
            <span>RAMAH-NETWATCH © 2026</span>
            <span>BUILD SMART. STAY SECURE.</span>
          </footer>
        </div>
      </section>
    </main>
  );
}

export default App;
