import { describe, it, expect } from 'vitest';
import { escapeHtml, formatTimeAgo } from '@utils/helpers.js';
import { groupMessagesByDate } from '@utils/date.js';

describe('escapeHtml', () => {
  it('should escape HTML entities', () => {
    expect(escapeHtml('<script>alert("xss")</script>')).toBe('&lt;script&gt;alert("xss")&lt;/script&gt;');
  });

  it('should handle empty/null input', () => {
    expect(escapeHtml('')).toBe('');
    expect(escapeHtml(null)).toBe('');
    expect(escapeHtml(undefined)).toBe('');
  });
});

describe('formatTimeAgo', () => {
  it('should return empty for no timestamp', () => {
    expect(formatTimeAgo(null)).toBe('');
    expect(formatTimeAgo(undefined)).toBe('');
  });

  it('should return "just now" for recent timestamps', () => {
    const now = Math.floor(Date.now() / 1000);
    expect(formatTimeAgo(now)).toBe('just now');
  });

  it('should format minutes ago', () => {
    const fiveMinAgo = Math.floor(Date.now() / 1000) - 300;
    expect(formatTimeAgo(fiveMinAgo)).toBe('5m ago');
  });
});

describe('groupMessagesByDate', () => {
  it('should return empty object for no messages', () => {
    expect(groupMessagesByDate([])).toEqual({});
    expect(groupMessagesByDate(null)).toEqual({});
  });

  it('should group today messages under "Today"', () => {
    const now = Math.floor(Date.now() / 1000);
    const result = groupMessagesByDate([{ timestamp: now, message: 'hi' }]);
    expect(result['Today']).toHaveLength(1);
  });
});