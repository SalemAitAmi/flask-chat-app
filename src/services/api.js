/**
 * API service functions with consolidated fetch helper.
 */

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...options.headers },
    ...options
  });
  const data = await response.json();
  if (options.expectOk !== false && data.status !== 'OK' && !response.ok) {
    throw new Error(data.message || 'Request failed');
  }
  return data;
}

async function apiGet(url) {
  return apiRequest(url);
}

async function apiPost(url, body) {
  return apiRequest(url, { method: 'POST', body: JSON.stringify(body) });
}

export async function fetchChats() {
  const data = await apiGet('/api/chats');
  return data.chats;
}

export async function fetchChat(chatId) {
  const data = await apiGet(`/api/chat/${chatId}`);
  return data.chat;
}

export async function createChat(participants, isGroup) {
  const data = await apiPost('/api/create_chat', { participants, is_group: isGroup });
  return data.chat_id;
}

export async function sendMessage(chatId, encryptedMessage, messageCounter, isGroup) {
  return apiPost('/api/send_message', {
    chat_id: chatId,
    encrypted_message: encryptedMessage,
    message_counter: messageCounter,
    is_group: isGroup
  });
}

export async function updateChatName(chatId, name) {
  return apiPost('/api/update_chat_name', { chat_id: chatId, name });
}

export async function addUserToChat(chatId, username) {
  return apiPost('/api/add_user_to_chat', { chat_id: chatId, username });
}

export async function removeUserFromChat(chatId, username) {
  return apiPost('/api/remove_user_from_chat', { chat_id: chatId, username });
}

export const fetchPublicKey = (username) => apiGet(`/api/e2e/public_key/${username}`);
export const fetchPassphraseSalt = (username) => apiGet(`/api/e2e/passphrase_salt/${username}`);
export const fetchChatNonce = (chatId) => apiGet(`/api/e2e/chat_nonce/${chatId}`);
export const fetchPreKeyStatus = (username) => apiGet(`/api/e2e/prekey_status/${username}`);
export const fetchGroupTreeState = (chatId) => apiGet(`/api/group/tree_state/${chatId}`);

export const updateSignedPreKey = (username, signedPreKey) => 
  apiPost('/api/e2e/update_signed_prekey', { username, signed_pre_key: signedPreKey });

export const addOneTimePreKeys = (username, keys) => 
  apiPost('/api/e2e/add_onetime_prekeys', { username, one_time_pre_keys: keys });

export const uploadGroupTreeState = (chatId, treeState) => 
  apiPost('/api/group/tree_state', { chat_id: chatId, tree_state: treeState });

export const submitTestResults = (testType, results, markdown) => 
  apiPost('/api/test/results', { test_type: testType, results, markdown });