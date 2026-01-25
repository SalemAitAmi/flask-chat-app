/**
 * API service functions.
 */

export async function fetchChats() {
  const response = await fetch('/api/chats');
  const data = await response.json();
  if (data.status === 'OK') return data.chats;
  throw new Error(data.message || 'Failed to fetch chats');
}

export async function fetchChat(chatId) {
  const response = await fetch(`/api/chat/${chatId}`);
  const data = await response.json();
  if (data.status === 'OK') return data.chat;
  throw new Error(data.message || 'Failed to fetch chat');
}

export async function createChat(participants, isGroup) {
  const response = await fetch('/api/create_chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ participants, is_group: isGroup })
  });
  const data = await response.json();
  if (data.status === 'OK') return data.chat_id;
  throw new Error(data.message || 'Failed to create chat');
}

export async function sendMessage(chatId, encryptedMessage, messageCounter, isGroup) {
  const response = await fetch('/api/send_message', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      encrypted_message: encryptedMessage,
      message_counter: messageCounter,
      is_group: isGroup
    })
  });
  const data = await response.json();
  if (data.status !== 'OK') throw new Error(data.message || 'Failed to send message');
  return data;
}

export async function updateChatName(chatId, name) {
  const response = await fetch('/api/update_chat_name', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, name })
  });
  return response.json();
}

export async function addUserToChat(chatId, username) {
  const response = await fetch('/api/add_user_to_chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, username })
  });
  return response.json();
}

export async function removeUserFromChat(chatId, username) {
  const response = await fetch('/api/remove_user_from_chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, username })
  });
  return response.json();
}

export async function fetchPublicKey(username) {
  const response = await fetch(`/api/e2e/public_key/${username}`);
  return response.json();
}

export async function fetchPassphraseSalt(username) {
  const response = await fetch(`/api/e2e/passphrase_salt/${username}`);
  return response.json();
}

export async function fetchChatNonce(chatId) {
  const response = await fetch(`/api/e2e/chat_nonce/${chatId}`);
  return response.json();
}

export async function fetchPreKeyStatus(username) {
  const response = await fetch(`/api/e2e/prekey_status/${username}`);
  return response.json();
}

export async function updateSignedPreKey(username, signedPreKey) {
  const response = await fetch('/api/e2e/update_signed_prekey', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, signed_pre_key: signedPreKey })
  });
  return response.json();
}

export async function addOneTimePreKeys(username, keys) {
  const response = await fetch('/api/e2e/add_onetime_prekeys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, one_time_pre_keys: keys })
  });
  return response.json();
}

export async function fetchGroupTreeState(chatId) {
  const response = await fetch(`/api/group/tree_state/${chatId}`);
  return response.json();
}

export async function uploadGroupTreeState(chatId, treeState) {
  const response = await fetch('/api/group/tree_state', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, tree_state: treeState })
  });
  return response.json();
}

export async function submitTestResults(testType, results, markdown) {
  const response = await fetch('/api/test/results', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ test_type: testType, results, markdown })
  });
  return response.json();
}

export async function fetchCurrentUser() {
  const response = await fetch('/api/current_user');
  if (response.ok) {
    return response.json();
  }
  return { status: 'error' };
}