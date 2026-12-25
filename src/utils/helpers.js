/**
 * Sync user's timezone with backend (display preference only).
 */
export async function syncTimezoneWithBackend() {
  const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (localStorage.getItem('tz_synced') === localTz) return;
  try {
    await fetch('/update_timezone', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ timezone: localTz }) });
    localStorage.setItem('tz_synced', localTz);
  } catch (err) {
    console.warn('Could not sync time-zone:', err);
  }
}

/**
 * Format time ago string from timestamp.
 * @param {number} timestamp - Unix timestamp in seconds
 */
export function formatTimeAgo(timestamp) {
  if (!timestamp) return '';
  const diffSec = Math.floor((Date.now() - timestamp * 1000) / 1000);
  const diffMin = Math.floor(diffSec / 60);
  const diffHour = Math.floor(diffMin / 60);
  const diffDay = Math.floor(diffHour / 24);
  if (diffSec < 60) return 'just now';
  if (diffMin < 60) return `${diffMin}m ago`;
  if (diffHour < 24) return `${diffHour}h ago`;
  if (diffDay < 30) return `${diffDay}d ago`;
  if (diffDay < 365) return `${Math.floor(diffDay / 30)}mo ago`;
  return `${Math.floor(diffDay / 365)}y ago`;
}