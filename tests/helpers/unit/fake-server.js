/**
 * In-memory implementation of the server API used by the crypto manager.
 * Mirrors app.py / db_management.py rules: creator rule, epoch CAS, membership
 * limits, promotion/demotion (type recomputed from participant count), OTPK claim.
 */
export function createFakeServer() {
  const users = new Map();
  const chats = new Map();
  const events = [];
  let nextChatId = 1;
  const ok = (extra = {}) => ({ status: 'OK', ...extra });
  const fail = (status, message) => ({ status, message });
  const now = () => Math.floor(Date.now() / 1000);
  const typeOf = (c) => (c.participants.length >= 3 ? 'group' : 'direct');

  const publicKeysOf = (u) => {
    const r = users.get(u);
    const spk = r.signedPreKeys[r.signedPreKeys.length - 1] ?? null;
    return { username: u, identity_key: r.identity_key, signing_key: r.signing_key, signed_pre_key: spk ? { ...spk } : null };
  };
  const chatView = (c, withMessages) => ({
    id: c.id, type: typeOf(c), name: c.name, creator: c.creator,
    participants: c.participants.map(username => ({ username })),
    current_epoch: c.epochs.length ? c.epochs.length - 1 : null,
    messages: withMessages ? c.messages : []
  });

  function clientFor(me) {
    const member = (c) => !!c && c.participants.includes(me);
    return {
      async register(p) {
        if (users.has(p.username)) return fail('BAD', 'Username already exists');
        users.set(p.username, { username: p.username, password: p.password, passphrase_salt: p.passphrase_salt,
          identity_key: p.identity_key, signing_key: p.signing_key,
          signedPreKeys: [{ ...p.signed_pre_key, created_at: now() }],
          oneTimePreKeys: (p.one_time_pre_keys || []).map(k => ({ ...k, claimed_by: null })) });
        return ok();
      },
      async login(username) { return users.has(username) ? ok({ username }) : fail('BAD', 'Invalid credentials'); },
      async logout() { return ok(); },
      async session() { return ok({ username: me }); },
      async updateTimezone() { return ok(); },
      async fetchUsers() { return ok({ users: [...users.keys()].filter(u => u !== me) }); },
      async fetchPassphraseSalt(u) { return u === me ? ok({ passphrase_salt: users.get(u).passphrase_salt }) : fail('FORBIDDEN', 'Access denied'); },
      async fetchPublicKeys(u) { return users.has(u) ? ok(publicKeysOf(u)) : fail('ERROR', 'User not found'); },
      async claimPreKey(u) {
        if (!users.has(u)) return fail('ERROR', 'User not found');
        const otpk = users.get(u).oneTimePreKeys.find(k => !k.claimed_by);
        if (otpk) otpk.claimed_by = me;
        return ok({ ...publicKeysOf(u), one_time_pre_key: otpk ? { key_id: otpk.key_id, public_key: otpk.public_key, signature: otpk.signature } : null });
      },
      async fetchPreKeyStatus(u) {
        if (u !== me) return fail('FORBIDDEN', 'Access denied');
        const r = users.get(u);
        const spk = r.signedPreKeys[r.signedPreKeys.length - 1];
        return ok({ signed_prekey_id: spk?.key_id ?? null, signed_prekey_created_at: spk?.created_at ?? null,
                    unclaimed_onetime_count: r.oneTimePreKeys.filter(k => !k.claimed_by).length,
                    next_onetime_key_id: Math.max(0, ...r.oneTimePreKeys.map(k => k.key_id)) + 1 });
      },
      async uploadPreKeys(p) {
        const r = users.get(me);
        if (p.signed_pre_key) {
          const cur = r.signedPreKeys[r.signedPreKeys.length - 1];
          if (cur && p.signed_pre_key.key_id <= cur.key_id) return fail('BAD', 'Signed pre-key id must increase');
          r.signedPreKeys.push({ ...p.signed_pre_key, created_at: now() });
        }
        for (const k of p.one_time_pre_keys || []) if (!r.oneTimePreKeys.some(x => x.key_id === k.key_id)) r.oneTimePreKeys.push({ ...k, claimed_by: null });
        return ok();
      },
      async fetchChats() {
        return ok({ chats: [...chats.values()].filter(member).map(c => ({ ...chatView(c, false), last_message: c.messages[c.messages.length - 1] ?? null })) });
      },
      async fetchChat(id, { messages = true } = {}) {
        const c = chats.get(Number(id));
        if (!c) return fail('ERROR', 'Chat not found');
        if (!member(c)) return fail('FORBIDDEN', 'Access denied');
        return ok({ chat: chatView(c, messages) });
      },
      async createChat(participants) {
        const all = [...new Set([me, ...participants])];
        if (all.some(u => !users.has(u))) return fail('BAD', 'Unknown user');
        if (all.length === 2) {
          const existing = [...chats.values()].find(c => typeOf(c) === 'direct' && all.every(u => c.participants.includes(u)));
          if (existing) return ok({ chat_id: existing.id, created: false });
        }
        const c = { id: nextChatId++, name: null, creator: me, participants: all, messages: [], epochs: [] };
        chats.set(c.id, c);
        return ok({ chat_id: c.id, created: true });
      },
      async updateChatName(id, name) {
        const c = chats.get(Number(id));
        if (!member(c)) return fail('FORBIDDEN', 'Access denied');
        if (typeOf(c) !== 'group') return fail('BAD', 'Only group chats can be renamed');
        c.name = name || null;
        return ok();
      },
      async sendMessage(id, envelope) {
        const c = chats.get(Number(id));
        if (!member(c)) return fail('FORBIDDEN', 'Access denied');
        if (envelope.sender !== me || envelope.kind !== 'tbgdh') return fail('BAD', 'sender/kind mismatch');
        const m = { id: c.messages.length + 1, seq: c.messages.length + 1, sender: me, envelope: JSON.stringify(envelope), timestamp: now() };
        c.messages.push(m);
        events.push({ type: 'new_message', chat_id: c.id, ...m });
        return ok({ message: m });
      },
      async fetchEpochs(id, since = 0) {
        const c = chats.get(Number(id));
        if (!member(c)) return fail('FORBIDDEN', 'Access denied');
        return ok({ epochs: c.epochs.filter(e => e.epoch >= since) });
      },
      async commitEpoch(id, record) {
        const c = chats.get(Number(id));
        if (!member(c)) return fail('FORBIDDEN', 'Access denied');
        const body = JSON.parse(record.body);
        const expected = c.epochs.length;
        if (body.epoch !== expected) return { status: 'CONFLICT', message: 'Epoch conflict', current_epoch: expected - 1 };
        if (body.committer !== me || body.groupId !== String(c.id)) return fail('BAD', 'committer mismatch');
        if (['create', 'add', 'remove'].includes(body.type) && me !== c.creator) return fail('FORBIDDEN', 'Only the conversation creator can set up or change membership');
        if (body.type === 'create') {
          const owners = new Set(body.leaves.map(l => l.owner));
          if (owners.size !== c.participants.length || !c.participants.every(u => owners.has(u))) return fail('BAD', 'create must cover participants');
        } else if (body.type === 'add') {
          if (!users.has(body.target) || c.participants.includes(body.target) || c.participants.length >= 16) return fail('BAD', 'invalid add');
          c.participants.push(body.target);
        } else if (body.type === 'remove') {
          if (!c.participants.includes(body.target) || body.target === me || c.participants.length - 1 < 2) return fail('BAD', 'invalid remove');
          c.participants = c.participants.filter(u => u !== body.target);
        } else if (body.type !== 'update') return fail('BAD', 'unknown type');
        c.epochs.push({ epoch: expected, committer: me, type: body.type, target: body.target, body: record.body, signature: record.signature, created_at: now() });
        events.push({ type: 'chat_epoch', chat_id: c.id, epoch: expected, committer: me, commitType: body.type, target: body.target });
        return ok({ epoch: expected, type: body.type, target: body.target, kind: typeOf(c), participants: c.participants.map(username => ({ username })) });
      }
    };
  }
  return { clientFor, users, chats, events };
}