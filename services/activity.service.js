import {
  ACTIVITY_STATUS,
  DEFAULT_SECURITY_SETTINGS,
  LOCAL_STORAGE_KEYS,
} from "../utils/constants.js";
import { escapeCsvCell, generateId } from "../utils/helpers.js";
import { localGet, localSet } from "./storage.service.js";

/**
 * Records a sanitized security activity log entry without storing secrets, URLs, or form data.
 */
export async function logActivity({
  eventType,
  status = ACTIVITY_STATUS.INFO,
  description = "",
}) {
  const data = await localGet([
    LOCAL_STORAGE_KEYS.ACTIVITY_LOGS,
    LOCAL_STORAGE_KEYS.SECURITY,
  ]);
  const logs = Array.isArray(data[LOCAL_STORAGE_KEYS.ACTIVITY_LOGS])
    ? data[LOCAL_STORAGE_KEYS.ACTIVITY_LOGS]
    : [];
  const security =
    data[LOCAL_STORAGE_KEYS.SECURITY] || DEFAULT_SECURITY_SETTINGS;
  const maxLogs = Number.isInteger(security.maxActivityLogs)
    ? security.maxActivityLogs
    : DEFAULT_SECURITY_SETTINGS.maxActivityLogs;

  const entry = {
    id: generateId(),
    eventType: String(eventType || "UNKNOWN"),
    timestamp: Date.now(),
    status: Object.values(ACTIVITY_STATUS).includes(status)
      ? status
      : ACTIVITY_STATUS.INFO,
    description: String(description || "").slice(0, 240),
  };

  // Newest first
  const nextLogs = [entry, ...logs].slice(0, maxLogs);
  await localSet({ [LOCAL_STORAGE_KEYS.ACTIVITY_LOGS]: nextLogs });
  return entry;
}

export async function getActivityLogs(filters = {}) {
  const data = await localGet([LOCAL_STORAGE_KEYS.ACTIVITY_LOGS]);
  const logs = Array.isArray(data[LOCAL_STORAGE_KEYS.ACTIVITY_LOGS])
    ? data[LOCAL_STORAGE_KEYS.ACTIVITY_LOGS]
    : [];

  const search =
    typeof filters.search === "string"
      ? filters.search.trim().toLowerCase()
      : "";
  const eventType =
    typeof filters.eventType === "string" && filters.eventType !== "ALL"
      ? filters.eventType
      : "";
  const status =
    typeof filters.status === "string" && filters.status !== "ALL"
      ? filters.status
      : "";
  const dateFrom = filters.dateFrom
    ? new Date(filters.dateFrom).setHours(0, 0, 0, 0)
    : null;
  const dateTo = filters.dateTo
    ? new Date(filters.dateTo).setHours(23, 59, 59, 999)
    : null;

  const filtered = logs.filter((item) => {
    if (eventType && item.eventType !== eventType) return false;
    if (status && item.status !== status) return false;
    if (dateFrom && Number.isFinite(dateFrom) && item.timestamp < dateFrom)
      return false;
    if (dateTo && Number.isFinite(dateTo) && item.timestamp > dateTo)
      return false;
    if (search) {
      const hay =
        `${item.id} ${item.eventType} ${item.status} ${item.description}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  const pageSize =
    Number.isInteger(filters.pageSize) && filters.pageSize > 0
      ? Math.min(filters.pageSize, 100)
      : 20;
  const totalItems = filtered.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const page =
    Number.isInteger(filters.page) && filters.page > 0
      ? Math.min(filters.page, totalPages)
      : 1;
  const start = (page - 1) * pageSize;

  return {
    items: filtered.slice(start, start + pageSize),
    totalItems,
    totalPages,
    page,
    pageSize,
    allFilteredCount: filtered.length,
  };
}

export async function exportActivityLogs(format = "json", filters = {}) {
  const { totalItems } = await getActivityLogs({
    ...filters,
    page: 1,
    pageSize: 1,
  });
  const result = await getActivityLogs({
    ...filters,
    page: 1,
    pageSize: Math.max(totalItems, 1),
  });

  if (format === "csv") {
    const header = [
      "id",
      "timestamp_iso",
      "eventType",
      "status",
      "description",
    ].join(",");
    const rows = result.items.map((item) =>
      [
        escapeCsvCell(item.id),
        escapeCsvCell(new Date(item.timestamp).toISOString()),
        escapeCsvCell(item.eventType),
        escapeCsvCell(item.status),
        escapeCsvCell(item.description),
      ].join(","),
    );
    return {
      mimeType: "text/csv;charset=utf-8",
      filename: `browseguard-activity-logs-${new Date().toISOString().slice(0, 10)}.csv`,
      content: [header, ...rows].join("\n"),
    };
  }

  return {
    mimeType: "application/json;charset=utf-8",
    filename: `browseguard-activity-logs-${new Date().toISOString().slice(0, 10)}.json`,
    content: JSON.stringify(
      {
        application: "BrowseGuard",
        exportedAt: new Date().toISOString(),
        count: result.items.length,
        logs: result.items,
      },
      null,
      2,
    ),
  };
}

export async function clearActivityLogs() {
  await localSet({ [LOCAL_STORAGE_KEYS.ACTIVITY_LOGS]: [] });
}
