import axios from 'axios';

const API_BASE_URL = 'http://localhost:5000/api';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json'
  }
});

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem('authToken');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && error.response?.data?.code === 'TOKEN_EXPIRED') {
      localStorage.removeItem('authToken');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

class TeamChatAPI {
  static async searchUsers(query) {
    const response = await apiClient.get('/users/search', {
      params: { query }
    });
    return response.data;
  }

  static async getContacts() {
    const response = await apiClient.get('/contacts');
    return response.data;
  }

  static async addContact(contactId) {
    const response = await apiClient.post('/contacts', {
      contactId
    });
    return response.data;
  }

  static async getConversation(contactId) {
    const response = await apiClient.get(`/messages/${contactId}`);
    return response.data;
  }

  static async sendMessage(receiverId, content, signature = null) {
    const response = await apiClient.post('/messages', {
      receiverId,
      content,
      signature
    });
    return response.data;
  }

  static async deleteMessage(messageId) {
    const response = await apiClient.delete(`/messages/${messageId}`);
    return response.data;
  }

  static async uploadEncryptedFile(formData) {
    const response = await apiClient.post('/uploadsendpoint', formData, {
      headers: {
        'Content-Type': 'multipart/form-data'
      }
    });
    return response.data;
  }

  static async createGroup(payload) {
    const response = await apiClient.post('/groups', payload);
    return response.data;
  }

  static async getGroups() {
    const response = await apiClient.get('/groups');
    return response.data;
  }

  static async getGroupDetails(groupId) {
    const response = await apiClient.get(`/groups/${groupId}`);
    return response.data;
  }

  static async addGroupMember(groupId, payload) {
    const response = await apiClient.post(`/groups/${groupId}/members`, payload);
    return response.data;
  }

  static async removeGroupMember(groupId, userId) {
    const response = await apiClient.delete(`/groups/${groupId}/members/${userId}`);
    return response.data;
  }

  static async leaveGroup(groupId) {
    const response = await apiClient.delete(`/groups/${groupId}/members/me`);
    return response.data;
  }

  static async deleteGroup(groupId) {
    const response = await apiClient.delete(`/groups/${groupId}`);
    return response.data;
  }

  static async getGroupKeys() {
    const response = await apiClient.get('/groups/keys', {
      params: { ts: Date.now() }
    });
    return response.data;
  }

  static async rewrapMemberKey(groupId, userId, encryptedGroupKey) {
    const response = await apiClient.put(`/groups/${groupId}/members/${userId}/rewrap-key`, {
      encryptedGroupKey
    });
    return response.data;
  }

  static async rekeyGroup(groupId, payload) {
    const response = await apiClient.patch(`/groups/${groupId}/rekey`, payload);
    return response.data;
  }

  static async getGroupMessages(groupId) {
    const response = await apiClient.get(`/groups/${groupId}/messages`);
    return response.data;
  }

  static async sendGroupMessage(groupId, content, signature = null, newGroupKeyShares = null) {
    const response = await apiClient.post(`/groups/${groupId}/messages`, {
      content,
      signature,
      ...(newGroupKeyShares ? { newGroupKeyShares } : {})
    });
    return response.data;
  }

  static async uploadGroupFile(groupId, formData) {
    const response = await apiClient.post(`/groups/${groupId}/upload`, formData, {
      headers: {
        'Content-Type': 'multipart/form-data'
      }
    });
    return response.data;
  }
}

export default TeamChatAPI;
