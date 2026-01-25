/**
 * Group messages by date for display.
 * @param {Array} messages
 * @returns {Object} Messages grouped by date headers
 */
export function groupMessagesByDate(messages) {
  const result = {};
  if (!messages || messages.length === 0) return result;

  const today = new Date();
  const yesterday = new Date(today);
  yesterday.setDate(yesterday.getDate() - 1);

  const todayStr = today.toDateString();
  const yesterdayStr = yesterday.toDateString();

  for (const message of messages) {
    const messageDate = new Date(message.timestamp * 1000);
    const messageDateStr = messageDate.toDateString();

    let dateHeader;
    if (messageDateStr === todayStr) {
      dateHeader = 'Today';
    } else if (messageDateStr === yesterdayStr) {
      dateHeader = 'Yesterday';
    } else if (today - messageDate < 7 * 24 * 60 * 60 * 1000) {
      dateHeader = messageDate.toLocaleDateString(undefined, { weekday: 'long' });
    } else {
      dateHeader = messageDate.toLocaleDateString();
    }

    if (!result[dateHeader]) {
      result[dateHeader] = [];
    }
    result[dateHeader].push(message);
  }

  return result;
}