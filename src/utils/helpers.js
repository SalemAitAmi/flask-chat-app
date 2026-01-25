/**
 * Escape HTML to prevent XSS attacks.
 * @param {string} str
 * @returns {string}
 */
export function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

/**
 * Sync user's timezone with backend.
 */
export async function syncTimezoneWithBackend() {
  const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (localStorage.getItem('tz_synced') === localTz) return;
  try {
    await fetch('/update_timezone', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ timezone: localTz })
    });
    localStorage.setItem('tz_synced', localTz);
  } catch (err) {
    console.warn('Could not sync time-zone:', err);
  }
}

/**
 * Format time ago string from timestamp.
 * @param {number} timestamp - Unix timestamp in seconds
 * @returns {string}
 */
export function formatTimeAgo(timestamp) {
  if (!timestamp) return '';
  const messageDate = new Date(timestamp * 1000);
  const now = new Date();
  const diffMs = now - messageDate;
  const diffSec = Math.floor(diffMs / 1000);
  const diffMin = Math.floor(diffSec / 60);
  const diffHour = Math.floor(diffMin / 60);
  const diffDay = Math.floor(diffHour / 24);
  const diffMonth = Math.floor(diffDay / 30);
  const diffYear = Math.floor(diffDay / 365);

  if (diffSec < 60) return 'just now';
  if (diffMin < 60) return `${diffMin}m ago`;
  if (diffHour < 24) return `${diffHour}h ago`;
  if (diffDay < 30) return `${diffDay}d ago`;
  if (diffMonth < 12) return `${diffMonth}mo ago`;
  return `${diffYear}y ago`;
}