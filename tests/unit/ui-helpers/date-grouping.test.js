import { describe, it, expect } from 'vitest';
import { groupMessagesByDate } from '@utils/date.js';

describe('groupMessagesByDate', () => {
  it('returns empty object for no messages', () => {
    expect(groupMessagesByDate([])).toEqual({});
    expect(groupMessagesByDate(null)).toEqual({});
  });
  it('groups today and yesterday', () => {
    const now = Math.floor(Date.now() / 1000);
    const result = groupMessagesByDate([{ timestamp: now, text: 'a' }, { timestamp: now - 86400, text: 'b' }]);
    expect(result.Today).toHaveLength(1);
    expect(result.Yesterday).toHaveLength(1);
  });
});