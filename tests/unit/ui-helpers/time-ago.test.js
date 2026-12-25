import { describe, it, expect } from 'vitest';
import { formatTimeAgo } from '@utils/helpers.js';

describe('formatTimeAgo', () => {
  const now = Math.floor(Date.now() / 1000);
  it('handles empty input', () => { expect(formatTimeAgo(null)).toBe(''); });
  it('formats recent, minutes, hours and days', () => {
    expect(formatTimeAgo(now)).toBe('just now');
    expect(formatTimeAgo(now - 300)).toBe('5m ago');
    expect(formatTimeAgo(now - 7200)).toBe('2h ago');
    expect(formatTimeAgo(now - 3 * 86400)).toBe('3d ago');
  });
});