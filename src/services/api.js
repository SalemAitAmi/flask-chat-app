/**
 * REST transport. Every function returns the parsed JSON body with a `status`
 * field ('OK' | 'BAD' | 'ERROR' | 'CONFLICT' | 'FORBIDDEN' | 'UNAUTHORIZED').
 * `createApiClient` lets the crypto manager be tested against an in-memory server.
 * @module services/api
 */
export function createApiClient(fetchImpl = (...a) => fetch(...a)) {
  async function request(url, { method = 'GET', body } = {}) {
    let resp;
    try {
      resp = await fetchImpl(url, {
        method,
        credentials: 'same-origin',
        headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
        body: body !== undefined ? JSON.stringify(body) : undefined
      });
    } catch (e) {
      return { status: 'ERROR', message: `network error: ${e.message}` };
    }
    let data;
    try { data = await resp.json(); } catch { data = { status: 'ERROR', message: `HTTP ${resp.status}` }; }
    if (resp.status === 401) data.status = 'UNAUTHORIZED';
    if (resp.status === 403) data.status = 'FORBIDDEN';
    if (resp.status === 409) data.status = 'CONFLICT';
    return data;
  }
  const get = (url) => request(url);
  const post = (url, body) => request(url, { method: 'POST', body });

  return {
    login: (username, password) => post('/login', { username, password }),
    register: (payload) => post('/register', payload),
    logout: () => post('/logout'),
    session: () => get('/api/session'),
    updateTimezone: (timezone) => post('/update_timezone', { timezone }),
    fetchUsers: () => get('/api/users'),
    fetchPassphraseSalt: (username) => get(`/api/e2e/passphrase_salt/${encodeURIComponent(username)}`),
    fetchPublicKeys: (username) => get(`/api/e2e/public_key/${encodeURIComponent(username)}`),
    claimPreKey: (username) => post(`/api/e2e/claim_prekey/${encodeURIComponent(username)}`),
    fetchPreKeyStatus: (username) => get(`/api/e2e/prekey_status/${encodeURIComponent(username)}`),
    uploadPreKeys: (payload) => post('/api/e2e/prekeys', payload),
    fetchChats: () => get('/api/chats'),
    fetchChat: (chatId, { messages = true } = {}) => get(`/api/chat/${chatId}?messages=${messages ? 1 : 0}`),
    createChat: (participants) => post('/api/create_chat', { participants }),
    updateChatName: (chatId, name) => post('/api/update_chat_name', { chat_id: chatId, name }),
    sendMessage: (chatId, envelope) => post('/api/send_message', { chat_id: chatId, envelope }),
    fetchEpochs: (chatId, since = 0) => get(`/api/chat/${chatId}/epochs?since=${since}`),
    commitEpoch: (chatId, record) => post(`/api/chat/${chatId}/commit`, record)
  };
}

export const api = createApiClient();