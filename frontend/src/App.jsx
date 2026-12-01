import { useEffect, useState } from "react";
import "./App.css";

const navigation = [
  { label: "Overview", icon: "◫", active: true },
  { label: "Devices", icon: "▦" },
  { label: "Alerts", icon: "⚑" },
  { label: "Reports", icon: "▤" },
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
  const [deviceSearch, setDeviceSearch] = useState("");
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [enumeratingDeviceId, setEnumeratingDeviceId] = useState(null);
  const [deviceActionError, setDeviceActionError] = useState("");
  const [deviceActionMessage, setDeviceActionMessage] = useState("");
  const [alerts, setAlerts] = useState(null);
  const [alertsError, setAlertsError] = useState("");
  const [reportSummary, setReportSummary] = useState(null);
  const [reportsError, setReportsError] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [alertActionError, setAlertActionError] = useState("");
  const [updatingAlertId, setUpdatingAlertId] = useState(null);
  const [activePage, setActivePage] = useState("Overview");
  const [captureDuration, setCaptureDuration] = useState(10);
  const [captureMaxPackets, setCaptureMaxPackets] = useState(100);
  const [captureLoading, setCaptureLoading] = useState(false);
  const [captureError, setCaptureError] = useState("");
  const [captureResult, setCaptureResult] = useState(null);
  const [statisticsLoading, setStatisticsLoading] = useState(false);
  const [trafficStatisticsError, setTrafficStatisticsError] = useState("");
  const [trafficStatistics, setTrafficStatistics] = useState(null);
  const [detectionLoading, setDetectionLoading] = useState(false);
  const [detectionError, setDetectionError] = useState("");
  const [detectionResult, setDetectionResult] = useState(null);
  const [discoveryLoading, setDiscoveryLoading] = useState(false);
  const [discoveryError, setDiscoveryError] = useState("");
  const [discoveryResult, setDiscoveryResult] = useState(null);
  const [discoveryInterfaces, setDiscoveryInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [interfacesLoading, setInterfacesLoading] = useState(false);
  const [interfacesError, setInterfacesError] = useState("");
  const [alertPage, setAlertPage] = useState(1);
  const [alertPagination, setAlertPagination] = useState({
  total: 0,
  page: 1,
  pages: 1,
});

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

    async function fetchReports() {
      try {
        const response = await fetch("/api/reports/summary");

        if (!response.ok) {
          throw new Error("Unable to fetch reports");
        }

        const data = await response.json();

        if (!data.success) {
          throw new Error("Reports API returned an unsuccessful response");
        }

        if (active) {
          setReportSummary(data.report);
          setReportsError("");
        }
      } catch (err) {
        if (active) {
          setReportsError(err.message);
        }
      }
    }

    fetchReports();
    const interval = setInterval(fetchReports, 15000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    const timeout = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 350);

    return () => clearTimeout(timeout);
  }, [searchInput]);

  useEffect(() => {
    let active = true;

    async function fetchAlerts() {
      try {
        const isAlertsPage = activePage === "Alerts";

const params = new URLSearchParams({
  per_page: isAlertsPage ? "10" : "5",
  page: isAlertsPage ? String(alertPage) : "1",
});

        if (debouncedSearch) {
          params.set("search", debouncedSearch);
        }

        if (severityFilter !== "all") {
          params.set("severity", severityFilter);
        }

        if (statusFilter !== "all") {
          params.set("status", statusFilter);
        }

        const response = await fetch(
          `/api/alerts?${params.toString()}`
        );

        if (!response.ok) {
          throw new Error("Unable to fetch alerts");
        }

        const data = await response.json();

        if (!data.success) {
          throw new Error("Alert API returned an unsuccessful response");
        }

        if (active) {
          setAlerts(data.alerts);
setAlertPagination({
  total: data.total,
  page: data.page,
  pages: data.pages,
});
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
}, [
  debouncedSearch,
  severityFilter,
  statusFilter,
  activePage,
  alertPage,
]);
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
    async function handleTrafficStatistics() {
    setStatisticsLoading(true);
    setTrafficStatisticsError("");
    setTrafficStatistics(null);

    try {
      const response = await fetch("/api/monitoring/statistics", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          duration: Number(captureDuration),
          max_packets: Number(captureMaxPackets),
        }),
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "Traffic statistics failed.");
      }

      setTrafficStatistics(data.result);
    } catch (err) {
      setTrafficStatisticsError(err.message);
    } finally {
      setStatisticsLoading(false);
    }
  }
  async function handleThreatDetection() {
  setDetectionLoading(true);
  setDetectionError("");
  setDetectionResult(null);

  try {
    const response = await fetch("/api/monitoring/detect", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        duration: Number(captureDuration),
        max_packets: Number(captureMaxPackets),
      }),
    });

    const data = await response.json();

    if (!response.ok || !data.success) {
      throw new Error(data.message || "Threat detection failed.");
    }

    setDetectionResult(data.result);
  } catch (err) {
    setDetectionError(err.message);
  } finally {
    setDetectionLoading(false);
  }
}
async function handleNetworkDiscovery() {
  if (!selectedInterface) {
  setDiscoveryError("Please select a network interface.");
  return;
}
  setDiscoveryLoading(true);
  setDiscoveryError("");
  setDiscoveryResult(null);

  try {
    const response = await fetch("/api/discovery/start", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
  interface: selectedInterface,
}),
    });

    const data = await response.json();

    if (!response.ok || !data.success) {
      throw new Error(data.message || "Network discovery failed.");
    }

    setDiscoveryResult(data.result);
  } catch (err) {
    setDiscoveryError(err.message);
  } finally {
    setDiscoveryLoading(false);
  }
}
    async function handlePacketCapture() {
    setCaptureLoading(true);
    setCaptureError("");
    setCaptureResult(null);

    try {
      const response = await fetch("/api/monitoring/capture", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          duration: Number(captureDuration),
          max_packets: Number(captureMaxPackets),
        }),
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "Packet capture failed.");
      }

      setCaptureResult(data.result);
    } catch (err) {
      setCaptureError(err.message);
    } finally {
      setCaptureLoading(false);
    }
  }
  async function handleDeviceEnumeration(deviceId) {
  setEnumeratingDeviceId(deviceId);
  setDeviceActionError("");
  setDeviceActionMessage("");

  try {
    const response = await fetch(
      `/api/devices/${deviceId}/enumerate`,
      { method: "POST" }
    );

    const data = await response.json();

    if (!response.ok || !data.success) {
      throw new Error(
        data.message || "Device enumeration failed."
      );
    }

    setDevices((currentDevices) =>
      (currentDevices || []).map((device) =>
        device.id === deviceId
          ? { ...device, ...data.device }
          : device
      )
    );

    setSelectedDevice((currentDevice) =>
      currentDevice?.id === deviceId
        ? { ...currentDevice, ...data.device }
        : currentDevice
    );

    setDeviceActionMessage(
      `Port enumeration completed for ${data.device.ip_address}.`
    );
  } catch (err) {
    setDeviceActionError(err.message);
  } finally {
    setEnumeratingDeviceId(null);
  }
}
  const currentNetworkDevices = (devices || []).filter(
  (device) => device.network_scope === "current"
);

const historicalDevices = (devices || []).filter(
  (device) => device.network_scope === "historical"
);

const unclassifiedDevices = (devices || []).filter(
  (device) => !["current", "historical"].includes(
    device.network_scope
  )
);

const filteredDevices = (devices || []).filter((device) => {
  const search = deviceSearch.trim().toLowerCase();

  if (!search) return true;

  return [
    device.ip_address,
    device.mac_address,
    device.hostname,
    device.operating_system,
    device.status,
    device.network_scope,
  ].some((value) =>
    String(value || "").toLowerCase().includes(search)
  );
});



const offlineDevices = currentNetworkDevices.filter(
  (device) => String(device.status).toLowerCase() === "offline"
).length;

  useEffect(() => {
    if (activePage !== "Discovery") {
      return;
    }

    let active = true;

    async function fetchDiscoveryInterfaces() {
      setInterfacesLoading(true);
      setInterfacesError("");

      try {
        const response = await fetch("/api/discovery/interfaces");
        const data = await response.json();

        if (!response.ok || !data.success) {
          throw new Error(
            data.message || "Unable to load network interfaces."
          );
        }

        if (active) {
          setDiscoveryInterfaces(data.interfaces);

          setSelectedInterface((current) => {
            if (
              current &&
              data.interfaces.some(
                (item) => item.name === current
              )
            ) {
              return current;
            }

            return data.interfaces[0]?.name || "";
          });
        }
      } catch (err) {
        if (active) {
          setInterfacesError(err.message);
        }
      } finally {
        if (active) {
          setInterfacesLoading(false);
        }
      }
    }

    fetchDiscoveryInterfaces();

    return () => {
      active = false;
    };
  }, [activePage]);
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
    <button
      type="button"
      key={item.label}
      className={`nav-item ${
        activePage === item.label ? "active" : ""
      }`}
      onClick={() => setActivePage(item.label)}
    >
      <span className="nav-icon">{item.icon}</span>
      <span>{item.label}</span>

      {activePage === item.label && (
        <span className="active-marker" />
      )}
    </button>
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
            <p className="breadcrumb">WORKSPACE / {activePage.toUpperCase()}</p>
<h1>
  {activePage === "Overview"
    ? "Security Overview"
    : activePage === "Alerts"
      ? "Security Alerts"
      : activePage}
</h1>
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
  {activePage === "Overview" && (
    <>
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
              <div className="alert-filters">
  <input
    type="search"
    className="alert-search"
    placeholder="Search alert type or IP address..."
    value={searchInput}
    onChange={(event) => {
  setSearchInput(event.target.value);
  setAlertPage(1);
}}
    aria-label="Search alerts"
  />

  <select
    className="alert-filter-select"
    value={severityFilter}
    onChange={(event) => {
  setSeverityFilter(event.target.value);
  setAlertPage(1);
}}
    aria-label="Filter by severity"
  >
    <option value="all">All severities</option>
    <option value="CRITICAL">Critical</option>
    <option value="HIGH">High</option>
    <option value="MEDIUM">Medium</option>
    <option value="LOW">Low</option>
  </select>

  <select
    className="alert-filter-select"
    value={statusFilter}
    onChange={(event) => {
  setStatusFilter(event.target.value);
  setAlertPage(1);
}}
    aria-label="Filter by status"
  >
    <option value="all">All statuses</option>
    <option value="new">New</option>
    <option value="acknowledged">Acknowledged</option>
    <option value="resolved">Resolved</option>
  </select>

  <button
    className="alert-clear-button"
    onClick={() => {
      setSearchInput("");
      setSeverityFilter("all");
      setStatusFilter("all");
      setAlertPage(1);
    }}
  >
    Clear
  </button>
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
                  <article
  className={`device-row ${
    selectedDevice?.id === device.id ? "selected-device" : ""
  }`}
  key={device.id}
  onClick={() => {
    setSelectedDevice(device);
    setDeviceActionError("");
    setDeviceActionMessage("");
  }}
>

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

                    <div className="device-row-labels">
  <span
    className={`device-status ${String(
      device.status || "unknown"
    ).toLowerCase()}`}
  >
    {device.status || "unknown"}
  </span>

  <span className={`network-scope ${device.network_scope || "unknown"}`}>
    {device.network_scope === "current"
      ? "Current network"
      : device.network_scope === "historical"
        ? "Historical"
        : "Unknown scope"}
  </span>
</div>

                  </article>
                ))}
                      </div>
      )}

      {selectedDevice && (
        <section className="device-detail-panel">
          <div className="panel-heading">
            <div>
              <h3>Device Details</h3>
              <p>
                {selectedDevice.hostname || "Unknown device"} ·{" "}
                {selectedDevice.ip_address}
              </p>
            </div>

            <button
              type="button"
              className="alert-clear-button"
              onClick={() => {
                setSelectedDevice(null);
                setDeviceActionError("");
                setDeviceActionMessage("");
              }}
            >
              Close
            </button>
          </div>

          <div className="device-detail-grid">
            <div>
              <span>IP Address</span>
              <strong>{selectedDevice.ip_address}</strong>
            </div>

            <div>
              <span>MAC Address</span>
              <strong>{selectedDevice.mac_address || "Unknown"}</strong>
            </div>

            <div>
              <span>Operating System</span>
              <strong>{selectedDevice.operating_system || "Unknown"}</strong>
            </div>

            <div>
              <span>Status</span>
              <strong>{selectedDevice.status || "Unknown"}</strong>
            </div>
            <div>
  <span>Network Scope</span>
  <strong>
    {selectedDevice.network_scope === "current"
      ? "Current network"
      : selectedDevice.network_scope === "historical"
        ? "Historical network"
        : "Unknown"}
  </strong>
</div>
          </div>

          <div className="device-port-heading">
            <div>
              <h4>Open Ports</h4>
              <p>
                {Array.isArray(selectedDevice.open_ports)
                  ? selectedDevice.open_ports.length
                  : 0}{" "}
                discovered ports
              </p>
            </div>

            <button
              type="button"
              className="alert-action-button"
              disabled={
                enumeratingDeviceId === selectedDevice.id ||
                !backendOnline
              }
              onClick={() =>
                handleDeviceEnumeration(selectedDevice.id)
              }
            >
              {enumeratingDeviceId === selectedDevice.id
                ? "Scanning..."
                : "Enumerate Ports"}
            </button>
          </div>

          {deviceActionError && (
            <p className="device-action-error">{deviceActionError}</p>
          )}

          {deviceActionMessage && (
            <p className="device-action-success">
              {deviceActionMessage}
            </p>
          )}

          {Array.isArray(selectedDevice.open_ports) &&
          selectedDevice.open_ports.length > 0 ? (
            <div className="device-port-list">
              <div className="device-port-header">
                <span>PORT</span>
                <span>PROTOCOL</span>
                <span>SERVICE</span>
                <span>VERSION</span>
                <span>STATE</span>
              </div>

              {selectedDevice.open_ports.map((port, index) => (
                <div
                  className="device-port-row"
                  key={`${port.port}-${port.protocol}-${index}`}
                >
                  <strong>{port.port}</strong>
                  <span>{port.protocol || "Unknown"}</span>
                  <span>{port.service || "Unknown"}</span>
                  <span>
                    {[port.product, port.version]
                      .filter(Boolean)
                      .join(" ") || "Unknown"}
                  </span>
                  <span className="port-open">
                    {port.state || "open"}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-state">
              <strong>No open ports recorded</strong>
              <p>Run port enumeration to inspect this device.</p>
            </div>
          )}
        </section>
      )}
    </section>
    </>
  )}

  {activePage === "Alerts" && (
    <section className="panel alerts-page">
      <div className="panel-heading">
        <div>
          <h3>Security Alerts</h3>
          <p>Search, filter, and investigate detected security events</p>
        </div>
        <strong>{alertPagination.total} total alerts</strong>
      </div>

      <div className="alert-filters">
        <input
          type="search"
          className="alert-search"
          placeholder="Search alert type or IP address..."
          value={searchInput}
          onChange={(event) => {
            setSearchInput(event.target.value);
            setAlertPage(1);
          }}
          aria-label="Search alerts"
        />

        <select
          className="alert-filter-select"
          value={severityFilter}
          onChange={(event) => {
            setSeverityFilter(event.target.value);
            setAlertPage(1);
          }}
          aria-label="Filter by severity"
        >
          <option value="all">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <select
          className="alert-filter-select"
          value={statusFilter}
          onChange={(event) => {
            setStatusFilter(event.target.value);
            setAlertPage(1);
          }}
          aria-label="Filter by status"
        >
          <option value="all">All statuses</option>
          <option value="new">New</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
        </select>

        <button
          className="alert-clear-button"
          onClick={() => {
            setSearchInput("");
            setSeverityFilter("all");
            setStatusFilter("all");
            setAlertPage(1);
          }}
        >
          Clear
        </button>
      </div>

      {alertsError && (
        <p className="statistics-error">{alertsError}</p>
      )}

      {alertActionError && (
        <p className="statistics-error">{alertActionError}</p>
      )}

      {alerts === null ? (
        <div className="empty-state">
          <strong>Loading security alerts...</strong>
        </div>
      ) : alerts.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">⚑</div>
          <strong>No matching security alerts</strong>
          <p>Try changing your search or filters.</p>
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
                <span className={`alert-severity ${alert.severity.toLowerCase()}`}>
                  {alert.severity}
                </span>

                <span className="alert-status">{alert.status}</span>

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

      <div className="alert-pagination">
        <span>
          Page {alertPagination.page} of {Math.max(alertPagination.pages, 1)}
        </span>

        <div>
          <button
            className="alert-action-button"
            disabled={alertPage <= 1}
            onClick={() => setAlertPage((page) => Math.max(page - 1, 1))}
          >
            Previous
          </button>

          <button
            className="alert-action-button"
            disabled={alertPage >= alertPagination.pages}
            onClick={() => setAlertPage((page) => page + 1)}
          >
            Next
          </button>
        </div>
      </div>
    </section>
  )}

  {activePage === "Devices" && (
  <section className="devices-page">
 <div className="device-summary-grid">
  <article className="device-summary-card">
    <span>Total inventory</span>
    <strong>{devices === null ? "--" : devices.length}</strong>
    <p>All recorded devices</p>
  </article>

  <article className="device-summary-card online-card">
    <span>Current network</span>
    <strong>
      {devices === null ? "--" : currentNetworkDevices.length}
    </strong>
    <p>Devices on the active network</p>
  </article>

  <article className="device-summary-card">
    <span>Historical devices</span>
    <strong>
      {devices === null ? "--" : historicalDevices.length}
    </strong>
    <p>Devices from previous networks</p>
  </article>

  <article className="device-summary-card offline-card">
    <span>Offline devices</span>
    <strong>{devices === null ? "--" : offlineDevices}</strong>
    <p>Offline on the current network</p>
  </article>

  <article className="device-summary-card unknown-card">
    <span>Unknown scope</span>
    <strong>
      {devices === null ? "--" : unclassifiedDevices.length}
    </strong>
    <p>Network scope not determined</p>
  </article>
</div>

    <section className="panel device-inventory-page">
      <div className="panel-heading">
        <div>
          <h3>Network device inventory</h3>
          <p>Manage and inspect discovered network devices</p>
        </div>

        <span className="device-total">
          {devices === null ? "--" : devices.length} devices
        </span>
      </div>

      <div className="device-search-container">
        <input
          type="search"
          className="alert-search"
          placeholder="Search IP, MAC, hostname or operating system..."
          value={deviceSearch}
          onChange={(event) => setDeviceSearch(event.target.value)}
        />

        <button
          type="button"
          className="alert-clear-button"
          onClick={() => setDeviceSearch("")}
        >
          Clear
        </button>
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
      ) : filteredDevices.length === 0 ? (
        <div className="empty-state">
          <strong>
            {devices.length === 0
              ? "No network devices discovered"
              : "No matching devices found"}
          </strong>
          <p>
            {devices.length === 0
              ? "Run network discovery to populate your inventory."
              : "Try another search term."}
          </p>
        </div>
      ) : (
        <div className="device-list">
          {filteredDevices.map((device) => (
<article
  className={`device-row ${
    selectedDevice?.id === device.id ? "selected-device" : ""
  }`}
  key={device.id}
  role="button"
  tabIndex={0}
  onClick={() => {
    setSelectedDevice(device);
    setDeviceActionError("");
    setDeviceActionMessage("");
  }}
  onKeyDown={(event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      setSelectedDevice(device);
      setDeviceActionError("");
      setDeviceActionMessage("");
    }
  }}
>              <div className="device-main">
                <strong>{device.hostname || "Unknown device"}</strong>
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
                <span>
                  First seen: {device.first_seen
                    ? new Date(device.first_seen).toLocaleString()
                    : "Unknown"}
                </span>
                <span>
                  Last seen: {device.last_seen
                    ? new Date(device.last_seen).toLocaleString()
                    : "Unknown"}
                </span>
              </div>

              <div className="device-row-labels">
  <span
    className={`device-status ${String(
      device.status || "unknown"
    ).toLowerCase()}`}
  >
    {device.status || "unknown"}
  </span>

  <span className={`network-scope ${device.network_scope || "unknown"}`}>
    {device.network_scope === "current"
      ? "Current network"
      : device.network_scope === "historical"
        ? "Historical"
        : "Unknown scope"}
  </span>
</div>
            </article>
          ))}
        </div>
      )}
            {selectedDevice && (
        <section className="device-detail-panel">
          <div className="panel-heading">
            <div>
              <h3>Device Details</h3>
              <p>
                {selectedDevice.hostname || "Unknown device"} ·{" "}
                {selectedDevice.ip_address}
              </p>
            </div>

            <button
              type="button"
              className="alert-clear-button"
              onClick={() => {
                setSelectedDevice(null);
                setDeviceActionError("");
                setDeviceActionMessage("");
              }}
            >
              Close
            </button>
          </div>

          <div className="device-detail-grid">
            <div>
              <span>IP Address</span>
              <strong>{selectedDevice.ip_address}</strong>
            </div>

            <div>
              <span>MAC Address</span>
              <strong>{selectedDevice.mac_address || "Unknown"}</strong>
            </div>

            <div>
              <span>Hostname</span>
              <strong>{selectedDevice.hostname || "Unknown"}</strong>
            </div>

            <div>
              <span>Operating System</span>
              <strong>{selectedDevice.operating_system || "Unknown"}</strong>
            </div>

            <div>
              <span>Status</span>
              <strong>{selectedDevice.status || "Unknown"}</strong>
            </div>
<div>
  <span>Network Scope</span>
  <strong>
    {selectedDevice.network_scope === "current"
      ? "Current network"
      : selectedDevice.network_scope === "historical"
        ? "Historical network"
        : "Unknown"}
  </strong>
</div>
            <div>
              <span>First Seen</span>
              <strong>
                {selectedDevice.first_seen
                  ? new Date(selectedDevice.first_seen).toLocaleString()
                  : "Unknown"}
              </strong>
            </div>

            <div>
              <span>Last Seen</span>
              <strong>
                {selectedDevice.last_seen
                  ? new Date(selectedDevice.last_seen).toLocaleString()
                  : "Unknown"}
              </strong>
            </div>
          </div>

          <div className="device-port-heading">
            <div>
              <h4>Open Ports</h4>
              <p>
                {Array.isArray(selectedDevice.open_ports)
                  ? selectedDevice.open_ports.length
                  : 0}{" "}
                discovered ports
              </p>
            </div>

            <button
              type="button"
              className="alert-action-button"
              disabled={
                enumeratingDeviceId === selectedDevice.id ||
                !backendOnline
              }
              onClick={() =>
                handleDeviceEnumeration(selectedDevice.id)
              }
            >
              {enumeratingDeviceId === selectedDevice.id
                ? "Scanning..."
                : "Enumerate Ports"}
            </button>
          </div>

          {deviceActionError && (
            <p className="device-action-error">{deviceActionError}</p>
          )}

          {deviceActionMessage && (
            <p className="device-action-success">{deviceActionMessage}</p>
          )}

          {Array.isArray(selectedDevice.open_ports) &&
          selectedDevice.open_ports.length > 0 ? (
            <div className="device-port-list">
              <div className="device-port-header">
                <span>PORT</span>
                <span>PROTOCOL</span>
                <span>SERVICE</span>
                <span>VERSION</span>
                <span>STATE</span>
              </div>

              {selectedDevice.open_ports.map((port, index) => (
                <div
                  className="device-port-row"
                  key={`${port.port}-${port.protocol}-${index}`}
                >
                  <strong>{port.port}</strong>
                  <span>{port.protocol || "Unknown"}</span>
                  <span>{port.service || "Unknown"}</span>
                  <span>
                    {[port.product, port.version]
                      .filter(Boolean)
                      .join(" ") || "Unknown"}
                  </span>
                  <span className="port-open">
                    {port.state || "open"}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-state">
              <strong>No open ports recorded</strong>
              <p>Run port enumeration to inspect this device.</p>
            </div>
          )}
        </section>
      )}
    </section>
  </section>
)}

{activePage === "Reports" && (
  <section className="reports-page">
    {reportsError && (
      <div className="panel">
        <p className="reports-error">
          Unable to load reports: {reportsError}
        </p>
      </div>
    )}

    {!reportSummary ? (
      <div className="panel">
        <div className="empty-state">
          <strong>
            {reportsError ? "Reports unavailable" : "Loading reports..."}
          </strong>
          <p>
            {reportsError
              ? "Check the backend connection and try again."
              : "Collecting network inventory and security statistics."}
          </p>
        </div>
      </div>
    ) : (
      <>
        <section className="section">
          <div className="section-heading">
            <div>
              <h3>Network Inventory</h3>
              <p>Overview of discovered network devices</p>
            </div>
            <div className="reports-heading-actions">
  <span className="live-label">
    <span className="status-dot online" />
    LIVE REPORT
  </span>

  <a
    href="/api/reports/export/pdf"
    className="reports-download-button"
    download="RAMAH-NETWATCH-Security-Report.pdf"
  >
    <span>↓</span>
    Download PDF
  </a>
</div>
          </div>

          <div className="stats-grid">
            <article className="stat-card">
              <div className="stat-top">
                <span>TOTAL DEVICES</span>
                <span className="stat-icon blue">▦</span>
              </div>
              <strong>{reportSummary.inventory.total_devices}</strong>
              <p>Recorded devices</p>
            </article>

            <article className="stat-card">
              <div className="stat-top">
                <span>CURRENT NETWORK</span>
                <span className="stat-icon blue">⌁</span>
              </div>
              <strong>{reportSummary.inventory.by_network_scope.current}</strong>
              <p>Devices on active network</p>
            </article>

            <article className="stat-card">
              <div className="stat-top">
                <span>HISTORICAL DEVICES</span>
                <span className="stat-icon purple">◷</span>
              </div>
              <strong>{reportSummary.inventory.by_network_scope.historical}</strong>
              <p>Devices from previous networks</p>
            </article>

            <article className="stat-card">
              <div className="stat-top">
                <span>OFFLINE DEVICES</span>
                <span className="stat-icon orange">!</span>
              </div>
              <strong>{reportSummary.inventory.by_status.offline}</strong>
              <p>Recorded as offline</p>
            </article>
          </div>
        </section>

        <section className="section">
          <div className="section-heading">
            <div>
              <h3>Security Overview</h3>
              <p>Recorded security alerts by severity</p>
            </div>
          </div>

          <div className="stats-grid">
            <article className="stat-card">
              <div className="stat-top">
                <span>TOTAL ALERTS</span>
                <span className="stat-icon blue">⚑</span>
              </div>
              <strong>{reportSummary.security.total_alerts}</strong>
              <p>All recorded alerts</p>
            </article>

            <article className="stat-card">
              <div className="stat-top">
                <span>CRITICAL</span>
                <span className="stat-icon purple">◆</span>
              </div>
              <strong>{reportSummary.security.by_severity.CRITICAL}</strong>
              <p>Critical severity alerts</p>
            </article>

            <article className="stat-card">
              <div className="stat-top">
                <span>HIGH</span>
                <span className="stat-icon red">!</span>
              </div>
              <strong>{reportSummary.security.by_severity.HIGH}</strong>
              <p>High severity alerts</p>
            </article>

            <article className="stat-card">
              <div className="stat-top">
                <span>MEDIUM / LOW</span>
                <span className="stat-icon orange">●</span>
              </div>
              <strong>
                {reportSummary.security.by_severity.MEDIUM +
                  reportSummary.security.by_severity.LOW}
              </strong>
              <p>Medium and low severity alerts</p>
            </article>
          </div>
        </section>

        <section className="panel reports-status-panel">
          <div className="panel-heading">
            <div>
              <h3>Alert Status Distribution</h3>
              <p>Current workflow status of recorded alerts</p>
            </div>
          </div>

          <div className="reports-status-grid">
            <div className="reports-status-item">
              <span className="reports-status-dot new" />
              <div>
                <strong>{reportSummary.security.by_status.new}</strong>
                <p>New</p>
              </div>
            </div>

            <div className="reports-status-item">
              <span className="reports-status-dot acknowledged" />
              <div>
                <strong>{reportSummary.security.by_status.acknowledged}</strong>
                <p>Acknowledged</p>
              </div>
            </div>

            <div className="reports-status-item">
              <span className="reports-status-dot resolved" />
              <div>
                <strong>{reportSummary.security.by_status.resolved}</strong>
                <p>Resolved</p>
              </div>
            </div>
          </div>
        </section>

        <section className="panel reports-recent-panel">
          <div className="panel-heading">
            <div>
              <h3>Recent Security Incidents</h3>
              <p>Latest recorded alerts from your network</p>
            </div>
            <strong>{reportSummary.security.total_alerts} total</strong>
          </div>

          {reportSummary.security.recent_alerts.length === 0 ? (
            <div className="empty-state">
              <strong>No security incidents recorded</strong>
              <p>Detected security alerts will appear here.</p>
            </div>
          ) : (
            <div className="reports-table-wrapper">
              <table className="reports-table">
                <thead>
                  <tr>
                    <th>ALERT TYPE</th>
                    <th>SEVERITY</th>
                    <th>SOURCE IP</th>
                    <th>STATUS</th>
                    <th>LAST DETECTED</th>
                  </tr>
                </thead>
                <tbody>
                  {reportSummary.security.recent_alerts.map((alert) => (
                    <tr key={alert.id}>
                      <td>
                        <strong>{alert.alert_type}</strong>
                        <span>{alert.description}</span>
                      </td>
                      <td>
                        <span className={`alert-severity ${(alert.severity || "low").toLowerCase()}`}>
                          {alert.severity}
                        </span>
                      </td>
                      <td>{alert.source_ip || "Unknown"}</td>
                      <td>
                        <span className={`reports-alert-status ${alert.status}`}>
                          {alert.status}
                        </span>
                      </td>
                      <td>
                        {alert.last_detected
                          ? new Date(alert.last_detected).toLocaleString()
                          : "Unknown"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </>
    )}
  </section>
)}

{activePage === "Monitoring" && (
  <>
    <section className="section">
      <div className="section-heading">
        <div>
          <h3>Network Packet Capture</h3>
          <p>Capture and inspect traffic on the configured network interface.</p>
        </div>
        <span className="live-label">PACKET ANALYSIS</span>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Capture Configuration</h3>
            <p>Choose how long to capture and the maximum number of packets.</p>
          </div>
        </div>

        <div className="capture-controls">
          <label>
            Capture duration (seconds)
            <input
              type="number"
              min="1"
              max="60"
              value={captureDuration}
              onChange={(event) => setCaptureDuration(event.target.value)}
            />
          </label>

          <label>
            Maximum packets
            <input
              type="number"
              min="1"
              max="1000"
              value={captureMaxPackets}
              onChange={(event) => setCaptureMaxPackets(event.target.value)}
            />
          </label>

          <button
            type="button"
            className="text-button"
            disabled={captureLoading}
            onClick={handlePacketCapture}
          >
            {captureLoading ? "Capturing..." : "Capture Traffic"}
          </button>
        </div>

        {captureError && (
          <p className="capture-error">{captureError}</p>
        )}

        {captureResult && (
          <div className="capture-results">
            <h3>Capture Results</h3>

            <div className="stats-grid">
              <div className="stat-card">
                <span className="stat-top">CAPTURED PACKETS</span>
                <strong>{captureResult.captured_packets}</strong>
                <p>Packets collected</p>
              </div>

              <div className="stat-card">
                <span className="stat-top">INTERFACE</span>
                <strong className="capture-interface">
                  {captureResult.interface || "Unknown"}
                </strong>
                <p>Capture interface</p>
              </div>
            </div>

            <p className="capture-notice">
              Capture completed. This is a finite packet capture, not continuous monitoring.
            </p>
          </div>
        )}
      </div>
    </section>
  </>
)}
{activePage === "Monitoring" && (
  <section className="section">
    <div className="section-heading">
      <div>
        <h3>Traffic Statistics</h3>
        <p>Analyze network traffic and identify communication patterns.</p>
      </div>
      <span className="live-label">TRAFFIC ANALYSIS</span>
    </div>

    <div className="panel">
      <div className="panel-heading">
        <div>
          <h3>Protocol and IP Statistics</h3>
          <p>Run a packet analysis to calculate network statistics.</p>
        </div>

        <button
          type="button"
          className="text-button"
          disabled={statisticsLoading}
          onClick={handleTrafficStatistics}
        >
          {statisticsLoading ? "Analyzing..." : "Analyze Traffic"}
        </button>
      </div>

      {trafficStatisticsError && (
        <p className="capture-error">{trafficStatisticsError}</p>
      )}

      {trafficStatistics && (
        <div className="traffic-results">
          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-top">TOTAL PACKETS</span>
              <strong>{trafficStatistics.total_packets}</strong>
              <p>Packets analyzed</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">TOTAL BYTES</span>
              <strong>
                {Number(trafficStatistics.total_bytes || 0).toLocaleString()}
              </strong>
              <p>Traffic volume in bytes</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">SOURCE IPs</span>
              <strong>{trafficStatistics.unique_source_ips}</strong>
              <p>Unique source addresses</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">DESTINATION IPs</span>
              <strong>{trafficStatistics.unique_destination_ips}</strong>
              <p>Unique destination addresses</p>
            </div>
          </div>

          <div className="content-grid traffic-details">
            <div className="panel">
              <h3>Protocol Distribution</h3>

              {Object.entries(
                trafficStatistics.protocol_distribution || {}
              ).length === 0 ? (
                <p className="traffic-empty">No protocol data available.</p>
              ) : (
                Object.entries(
                  trafficStatistics.protocol_distribution
                ).map(([protocol, count]) => (
                  <div className="protocol-row" key={protocol}>
                    <span>{protocol}</span>
                    <strong>{count}</strong>
                  </div>
                ))
              )}
            </div>

            <div className="panel">
              <h3>Top Source IPs</h3>

              {(trafficStatistics.top_source_ips || []).length === 0 ? (
                <p className="traffic-empty">No source IP data available.</p>
              ) : (
                trafficStatistics.top_source_ips.map((source) => (
                  <div className="protocol-row" key={source.ip_address}>
                    <span>{source.ip_address}</span>
                    <strong>{source.packet_count} packets</strong>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  </section>
)}
{activePage === "Discovery" && (
  <section className="section">
    <div className="section-heading">
      <div>
        <h3>Network Discovery</h3>
        <p>
          Discover active devices on your configured private network.
        </p>
      </div>
      <span className="live-label">NMAP DISCOVERY</span>
    </div>

    <div className="panel">
      <div className="panel-heading">
        <div>
          <h3>Network Device Discovery</h3>
          <p>
            Scan your configured network and synchronize discovered
            devices with the inventory.
          </p>
        </div>

        <button
          type="button"
          className="text-button"
          disabled={discoveryLoading}
          onClick={handleNetworkDiscovery}
        >
          {discoveryLoading ? "Discovering..." : "Start Discovery"}
        </button>
      </div>
      <div className="discovery-interface-control">
        <label htmlFor="discovery-interface">
          Network Interface
        </label>

        <select
          id="discovery-interface"
          value={selectedInterface}
          onChange={(event) =>
            setSelectedInterface(event.target.value)
          }
          disabled={
            interfacesLoading ||
            discoveryLoading ||
            discoveryInterfaces.length === 0
          }
        >
          {interfacesLoading && (
            <option value="">Loading interfaces...</option>
          )}

          {!interfacesLoading &&
            discoveryInterfaces.length === 0 && (
              <option value="">No available interfaces</option>
            )}

          {discoveryInterfaces.map((item) => (
            <option key={item.name} value={item.name}>
              {item.name} | {item.address} | {item.network}
            </option>
          ))}
        </select>

        {interfacesError && (
          <p className="capture-error">{interfacesError}</p>
        )}

        {!interfacesLoading &&
          discoveryInterfaces.length === 0 &&
          !interfacesError && (
            <p className="capture-error">
              No suitable private IPv4 network interfaces found.
            </p>
          )}
      </div>
      {discoveryError && (
        <p className="capture-error">{discoveryError}</p>
      )}

      {discoveryResult && (
        <div className="traffic-results">
          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-top">DEVICES DISCOVERED</span>
              <strong>{discoveryResult.discovered}</strong>
              <p>Devices found by Nmap</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">NEW DEVICES</span>
              <strong>{discoveryResult.created}</strong>
              <p>Added to inventory</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">UPDATED DEVICES</span>
              <strong>{discoveryResult.updated}</strong>
              <p>Existing records updated</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">TOTAL INVENTORY</span>
              <strong>{discoveryResult.total}</strong>
              <p>Device records</p>
            </div>
          </div>

          <div className="discovery-details">
            <div>
              <span>NETWORK INTERFACE</span>
              <strong>{discoveryResult.interface}</strong>
            </div>

            <div>
              <span>SCANNED NETWORK</span>
              <strong>{discoveryResult.network}</strong>
            </div>
          </div>

          <p className="capture-notice">
            Discovery completed. Results were synchronized with the
            device inventory.
          </p>
        </div>
      )}
    </div>
  </section>
)}
{activePage === "Monitoring" && (
  <section className="section">
    <div className="section-heading">
      <div>
        <h3>Threat Detection</h3>
        <p>Scan captured network traffic for suspicious activity.</p>
      </div>
      <span className="live-label">SECURITY ANALYSIS</span>
    </div>

    <div className="panel">
      <div className="panel-heading">
        <div>
          <h3>Network Threat Analysis</h3>
          <p>
            Detect port scans, ARP conflicts, DNS anomalies,
            and unknown devices.
          </p>
        </div>

        <button
          type="button"
          className="text-button"
          disabled={detectionLoading}
          onClick={handleThreatDetection}
        >
          {detectionLoading ? "Scanning..." : "Run Threat Detection"}
        </button>
      </div>

      {detectionError && (
        <p className="capture-error">{detectionError}</p>
      )}

      {detectionResult && (
        <div className="traffic-results">
          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-top">CAPTURED PACKETS</span>
              <strong>{detectionResult.captured_packets}</strong>
              <p>Packets analyzed</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">DETECTED ALERTS</span>
              <strong>{detectionResult.alert_count}</strong>
              <p>Alerts identified</p>
            </div>

            <div className="stat-card">
              <span className="stat-top">STORED ALERTS</span>
              <strong>{detectionResult.stored_alert_count}</strong>
              <p>Alerts saved to database</p>
            </div>
          </div>

          <div className="panel detection-alerts">
            <h3>Detection Results</h3>

            {(detectionResult.alerts || []).length === 0 ? (
              <p className="traffic-empty">
                No suspicious activity detected in this capture.
              </p>
            ) : (
              detectionResult.alerts.map((alert, index) => (
                <div
                  className="detection-alert"
                  key={`${alert.type}-${alert.source_ip || index}-${index}`}
                >
                  <div>
                    <strong>{alert.type.replaceAll("_", " ")}</strong>
                    <p>
                      Source IP: {alert.source_ip || "Not available"}
                    </p>
                  </div>

                  <span className={`severity-${(alert.severity || "low").toLowerCase()}`}>
                    {alert.severity || "UNKNOWN"}
                  </span>

                  <div className="detection-evidence">
                    {alert.destination_ip && (
                      <p>Destination IP: {alert.destination_ip}</p>
                    )}

                    {alert.unique_destination_ports !== undefined && (
                      <p>
                        Unique destination ports: {alert.unique_destination_ports}
                      </p>
                    )}

                    {alert.syn_packets !== undefined && (
                      <p>SYN packets: {alert.syn_packets}</p>
                    )}

                    {alert.ip_address && (
                      <p>IP address: {alert.ip_address}</p>
                    )}

                    {alert.conflicting_macs && (
                      <p>
                        Conflicting MACs: {alert.conflicting_macs.join(", ")}
                      </p>
                    )}

                    {alert.query_count !== undefined && (
                      <p>DNS queries: {alert.query_count}</p>
                    )}

                    {alert.unique_domain_count !== undefined && (
                      <p>
                        Unique domains: {alert.unique_domain_count}
                      </p>
                    )}

                    {alert.source_mac && (
                      <p>Source MAC: {alert.source_mac}</p>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  </section>
)}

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
