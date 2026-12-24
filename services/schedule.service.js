import { DEFAULT_SCHEDULES, LOCAL_STORAGE_KEYS } from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { validateSchedules } from '../utils/validators.js';
import { localGet, localSet } from './storage.service.js';

function parseHHMM(str) {
  const [h, m] = String(str || '00:00').split(':').map(Number);
  return h * 60 + m;
}

export async function getSchedules() {
  const data = await localGet([LOCAL_STORAGE_KEYS.SCHEDULES]);
  return { ...DEFAULT_SCHEDULES, ...(data[LOCAL_STORAGE_KEYS.SCHEDULES] || {}) };
}

export async function updateSchedules(partial) {
  const check = validateSchedules(partial);
  if (!check.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, check.error);
  }
  const current = await getSchedules();
  const next = { ...current, ...check.value };
  await localSet({ [LOCAL_STORAGE_KEYS.SCHEDULES]: next });
  return next;
}

/**
 * Checks whether `nowDate` falls inside a weekly HH:MM-HH:MM schedule window.
 * Supports both same-day (09:00-17:00) and overnight (18:00-08:00) ranges.
 */
export function isWithinSchedule(nowDate, days, startTime, endTime) {
  if (!Array.isArray(days) || days.length === 0) return false;
  const day = nowDate.getDay();
  const prevDay = (day + 6) % 7;
  const mins = nowDate.getHours() * 60 + nowDate.getMinutes();
  const start = parseHHMM(startTime);
  const end = parseHHMM(endTime);

  if (start === end) {
    return days.includes(day);
  }
  if (start < end) {
    return days.includes(day) && mins >= start && mins < end;
  }
  // Overnight window (e.g. 18:00 -> 08:00)
  if (mins >= start) {
    return days.includes(day);
  }
  if (mins < end) {
    return days.includes(prevDay);
  }
  return false;
}

/**
 * Returns a deterministic window key for the active schedule period so a scheduled
 * lock triggers once per window instead of re-locking immediately after manual unlock.
 */
export function getActiveBrowserScheduleKey(schedules, nowDate = new Date()) {
  if (!schedules || !schedules.browserScheduleEnabled) return null;
  if (
    !isWithinSchedule(
      nowDate,
      schedules.browserDays,
      schedules.browserStartTime,
      schedules.browserEndTime
    )
  ) {
    return null;
  }
  const mins = nowDate.getHours() * 60 + nowDate.getMinutes();
  const start = parseHHMM(schedules.browserStartTime);
  const end = parseHHMM(schedules.browserEndTime);
  const anchorDate = new Date(nowDate);
  if (start > end && mins < end) {
    anchorDate.setDate(anchorDate.getDate() - 1);
  }
  const ymd = anchorDate.toISOString().slice(0, 10);
  return `${ymd}_${schedules.browserStartTime}-${schedules.browserEndTime}`;
}

export function isWebsiteScheduleActive(schedules, nowDate = new Date()) {
  if (!schedules || !schedules.websiteScheduleEnabled) {
    return true;
  }
  return isWithinSchedule(
    nowDate,
    schedules.websiteDays,
    schedules.websiteStartTime,
    schedules.websiteEndTime
  );
}
