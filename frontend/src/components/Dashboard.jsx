import { useEffect, useMemo, useRef, useState } from 'react';
import { Container, Card, Button, Alert, Badge, Form, ListGroup, Modal, Tabs, Tab } from 'react-bootstrap';
import { io as createSocket } from 'socket.io-client';
import TeamChatAPI from '../services/TeamChatAPI';
import AuthAPI from '../services/AuthAPI';
import E2EEClient from '../services/E2EEClient';

const Dashboard = ({ user, e2eeKeys, isE2eeSynced, onLogout, onMFASetup, onBiometricSetup }) => {
  const [chatInput, setChatInput] = useState('');
  const [contacts, setContacts] = useState([]);
  const [activeContact, setActiveContact] = useState(null);
  const [groups, setGroups] = useState([]);
  const [activeGroupId, setActiveGroupId] = useState(null);
  const [groupMessages, setGroupMessages] = useState([]);
  const [groupDecryptedMap, setGroupDecryptedMap] = useState({});
  const [groupKeyMap, setGroupKeyMap] = useState({});
  const [isGroupsLoading, setIsGroupsLoading] = useState(false);
  const [messages, setMessages] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState([]);
  const [isContactsLoading, setIsContactsLoading] = useState(false);
  const [isMessagesLoading, setIsMessagesLoading] = useState(false);
  const [isSearchLoading, setIsSearchLoading] = useState(false);
  const [hasSearched, setHasSearched] = useState(false);
  const [chatError, setChatError] = useState(null);
  const [searchError, setSearchError] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [filePreviewUrl, setFilePreviewUrl] = useState('');
  const [isSendingFile, setIsSendingFile] = useState(false);
  const [isSendingMessage, setIsSendingMessage] = useState(false);
  const [decryptedImageMap, setDecryptedImageMap] = useState({});
  const [decryptingImageIds, setDecryptingImageIds] = useState(new Set());
  const [groupSelectedFile, setGroupSelectedFile] = useState(null);
  const [groupFilePreviewUrl, setGroupFilePreviewUrl] = useState('');
  const [groupDecryptedFileMap, setGroupDecryptedFileMap] = useState({});
  const [groupDecryptingFileIds, setGroupDecryptingFileIds] = useState(new Set());
  const [selectedImage, setSelectedImage] = useState('');
  const [isLightboxOpen, setIsLightboxOpen] = useState(false);
  const [decryptedMessagesMap, setDecryptedMessagesMap] = useState({});
  // isAutoGeneratingE2EE removed — key sync now handled in useAuth before authentication completes
  const pendingDecryptionsRef = useRef(new Set());
  const fileInputRef = useRef(null);
  const groupFileInputRef = useRef(null);
  const imageBlobUrlsRef = useRef(new Map());
  const groupFileBlobUrlsRef = useRef(new Map());
  const socketRef = useRef(null);
  const [sidebarTab, setSidebarTab] = useState('groups');
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [isGroupModalOpen, setIsGroupModalOpen] = useState(false);
  const [groupName, setGroupName] = useState('');
  const [groupDescription, setGroupDescription] = useState('');
  const [selectedGroupMembers, setSelectedGroupMembers] = useState(new Set());
  const [isCreatingGroup, setIsCreatingGroup] = useState(false);
  const [isGroupInfoOpen, setIsGroupInfoOpen] = useState(false);
  const [groupMembers, setGroupMembers] = useState([]);
  const [isGroupMembersLoading, setIsGroupMembersLoading] = useState(false);
  const [isAddMemberOpen, setIsAddMemberOpen] = useState(false);
  const [memberSearchQuery, setMemberSearchQuery] = useState('');
  const [memberSearchResults, setMemberSearchResults] = useState([]);
  const [isMemberSearchLoading, setIsMemberSearchLoading] = useState(false);
  const [memberSearchError, setMemberSearchError] = useState(null);
  const [isMemberActionLoading, setIsMemberActionLoading] = useState(false);
  const [selectedMemberProfile, setSelectedMemberProfile] = useState(null);
  const [showKeys, setShowKeys] = useState(false);
  const [hasLocalE2eeKeys, setHasLocalE2eeKeys] = useState(false);
  const [securityKeys, setSecurityKeys] = useState({
    publicKey: '',
    privateKey: ''
  });
  const E2EE_PREFIX = 'u/';
  const KEY_LOST_MESSAGE = 'Key lost: This message cannot be decrypted on this device.';
  const GROUP_KEY_CHANGED_MESSAGE = 'Message unavailable due to security key change';
  const GROUP_KEY_CACHE_PREFIX = 'groupKey';

  useEffect(() => {
    return () => {
      if (filePreviewUrl) {
        URL.revokeObjectURL(filePreviewUrl);
      }
      if (groupFilePreviewUrl) {
        URL.revokeObjectURL(groupFilePreviewUrl);
      }
      imageBlobUrlsRef.current.forEach((url) => URL.revokeObjectURL(url));
      imageBlobUrlsRef.current.clear();
      groupFileBlobUrlsRef.current.forEach((url) => URL.revokeObjectURL(url));
      groupFileBlobUrlsRef.current.clear();
    };
  }, [filePreviewUrl, groupFilePreviewUrl]);

  useEffect(() => {
    const socket = createSocket('http://localhost:5000', {
      withCredentials: true,
      // Send the session JWT on every (re)connection attempt so the server can
      // enforce auth + mandatory MFA on the socket. The function form is
      // re-evaluated on each reconnect, so a connection rejected before MFA
      // enrollment succeeds automatically once MFA is enabled.
      auth: (cb) => cb({ token: localStorage.getItem('authToken') })
    });

    socketRef.current = socket;
    socket.on('connect_error', (err) => {
      console.warn('Socket connection rejected:', err.message);
    });
    return () => {
      socket.disconnect();
    };
  }, []);

  useEffect(() => {
    const socket = socketRef.current;
    if (!socket || !user?.id) {
      return;
    }

    socket.emit('join_room', `user_${user.id}`);
  }, [user?.id]);

  const toBase64Utf8 = (plainText) => {
    const utf8Bytes = new TextEncoder().encode(plainText);
    let binary = '';
    utf8Bytes.forEach((byte) => {
      binary += String.fromCharCode(byte);
    });
    return window.btoa(binary);
  };

  const fromBase64Utf8 = (base64Value) => {
    const binary = window.atob(base64Value);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  };

  const encodeUBase64Payload = (jsonPayload) => {
    return `${E2EE_PREFIX}${toBase64Utf8(jsonPayload)}`;
  };

  const decodeUPayload = (value) => {
    if (typeof value !== 'string') {
      return '';
    }
    const trimmed = value.trim();
    if (!trimmed.startsWith(E2EE_PREFIX)) {
      return trimmed;
    }
    const payloadText = trimmed.slice(E2EE_PREFIX.length).trim();
    if (!payloadText) {
      return '';
    }
    return fromBase64Utf8(payloadText);
  };

  const encryptMessage = (plainText) => {
    return JSON.stringify({
      algorithm: 'LOCAL-E2EE-DEMO',
      ciphertext: toBase64Utf8(plainText)
    });
  };

  const decryptMessage = (content) => {
    if (typeof content !== 'string' || !content.trim()) {
      return { isEncrypted: false, payload: null };
    }

    const trimmedContent = content.trim();

    if (trimmedContent.startsWith(E2EE_PREFIX)) {
      const payloadText = trimmedContent.slice(E2EE_PREFIX.length).trim();

      if (!payloadText) {
        return { isEncrypted: true, payload: null };
      }

      try {
        const isEncryptedPayload = (parsed) => {
          if (!parsed || typeof parsed !== 'object') {
            return false;
          }
          if (parsed.ciphertext && parsed.algorithm === 'X25519-AES-256-GCM') {
            return true;
          }
          return Boolean(parsed.receiverBundle || parsed.senderBundle);
        };

        if (payloadText.startsWith('{')) {
          const parsed = JSON.parse(payloadText);
          if (isEncryptedPayload(parsed)) {
            return { isEncrypted: true, payload: parsed };
          }
        }

        const decodedJson = fromBase64Utf8(payloadText);
        const parsed = JSON.parse(decodedJson);
        if (isEncryptedPayload(parsed)) {
          return { isEncrypted: true, payload: parsed };
        }

        return { isEncrypted: true, payload: null };
      } catch (error) {
        console.warn('[Chat] Failed to normalize E2EE-prefixed message:', error.message);
        return { isEncrypted: true, payload: null };
      }
    }

    if (!trimmedContent.startsWith('{')) {
      return { isEncrypted: false, payload: null };
    }

    try {
      const parsed = JSON.parse(trimmedContent);
      if (parsed && parsed.ciphertext && parsed.algorithm === 'X25519-AES-256-GCM') {
        return { isEncrypted: true, payload: parsed };
      }
      if (parsed && (parsed.receiverBundle || parsed.senderBundle)) {
        return { isEncrypted: true, payload: parsed };
      }
      return { isEncrypted: false, payload: null };
    } catch (error) {
      console.warn('[Chat] Skipping non-JSON message content during encryption detection:', error.message);
      return { isEncrypted: false, payload: null };
    }
  };

  const normalizeBundle = (bundle) => {
    if (!bundle) {
      return null;
    }
    if (typeof bundle === 'string') {
      try {
        return JSON.parse(bundle);
      } catch {
        return null;
      }
    }
    return bundle;
  };

  const base64Pattern = /^[A-Za-z0-9+/\-_]*={0,2}$/;

  const isValidBase64 = (value) => {
    if (!value || typeof value !== 'string') {
      return false;
    }
    return base64Pattern.test(value.trim());
  };

  const getGroupKeyCacheKey = (groupId) => {
    if (!user?.id || !groupId) {
      return '';
    }
    return `${GROUP_KEY_CACHE_PREFIX}:${user.id}:${groupId}`;
  };

  const getCachedGroupKey = (groupId) => {
    const cacheKey = getGroupKeyCacheKey(groupId);
    if (!cacheKey) {
      return '';
    }
    const cached = localStorage.getItem(cacheKey);
    return cached || '';
  };

  const setCachedGroupKey = (groupId, groupKey) => {
    const cacheKey = getGroupKeyCacheKey(groupId);
    if (!cacheKey || !groupKey) {
      return;
    }
    localStorage.setItem(cacheKey, groupKey);
  };

  const clearCachedGroupKey = (groupId) => {
    const cacheKey = getGroupKeyCacheKey(groupId);
    if (!cacheKey) {
      return;
    }
    localStorage.removeItem(cacheKey);
  };

  const selectBundleForMessage = (message, payload) => {
    if (!payload) {
      return null;
    }
    if (payload.ciphertext && payload.algorithm === 'X25519-AES-256-GCM') {
      return payload;
    }
    const isOwn = Number(message?.senderId) === Number(user?.id);
    const chosen = isOwn ? payload.senderBundle : payload.receiverBundle;
    return normalizeBundle(chosen);
  };

  const getSenderPublicKeyForPayload = (message, payload) => {
    const embedded = payload?.senderPublicKey;
    if (embedded && typeof embedded === 'string') {
      return normalizePublicKey(embedded);
    }

    const isOwn = Number(message?.senderId) === Number(user?.id);
    if (isOwn) {
      return normalizePublicKey(getLocalPublicKeyBase64());
    }

    return normalizePublicKey(activeContact?.e2eePublicKey);
  };

  const ensurePrivateDecryption = (message) => {
    if (!message) {
      return '';
    }

    const cached = decryptedMessagesMap[message.id];
    if (cached) {
      return cached;
    }

    const encryptedState = decryptMessage(message.content);
    if (!encryptedState.isEncrypted) {
      return message.content || '';
    }

    if (pendingDecryptionsRef.current.has(message.id)) {
      return 'Decrypting...';
    }

    pendingDecryptionsRef.current.add(message.id);

    (async () => {
      try {
        const privateKey = await getPrivateKey();
        if (!privateKey) {
          setDecryptedMessagesMap((prevMap) => ({
            ...prevMap,
            [message.id]: KEY_LOST_MESSAGE
          }));
          return;
        }

        const senderPublicKey = getSenderPublicKeyForPayload(message, encryptedState.payload);
        if (!senderPublicKey) {
          setDecryptedMessagesMap((prevMap) => ({
            ...prevMap,
            [message.id]: KEY_LOST_MESSAGE
          }));
          return;
        }

        const bundle = selectBundleForMessage(message, encryptedState.payload);
        if (!bundle) {
          setDecryptedMessagesMap((prevMap) => ({
            ...prevMap,
            [message.id]: KEY_LOST_MESSAGE
          }));
          return;
        }

        const plaintext = await E2EEClient.decrypt(privateKey, senderPublicKey, bundle);
        setDecryptedMessagesMap((prevMap) => ({
          ...prevMap,
          [message.id]: plaintext
        }));
      } catch (error) {
        console.warn('[Chat] Failed to decrypt message:', error.name, error.message);
        setDecryptedMessagesMap((prevMap) => ({
          ...prevMap,
          [message.id]: 'Decryption Error'
        }));
      } finally {
        pendingDecryptionsRef.current.delete(message.id);
      }
    })();

    return 'Decrypting...';
  };

  const parseFileMessage = (plaintext) => {
    if (!plaintext || typeof plaintext !== 'string') {
      return null;
    }
    if (!plaintext.trim().startsWith('{')) {
      return null;
    }

    try {
      const parsed = JSON.parse(plaintext);
      if (parsed?.type === 'file' || parsed?.type === 'image') {
        return parsed;
      }
      return null;
    } catch {
      return null;
    }
  };

  const markImageDecrypting = (messageId) => {
    setDecryptingImageIds((prev) => {
      const next = new Set(prev);
      next.add(messageId);
      return next;
    });
  };

  const unmarkImageDecrypting = (messageId) => {
    setDecryptingImageIds((prev) => {
      const next = new Set(prev);
      next.delete(messageId);
      return next;
    });
  };

  const getPrivateKey = async () => {
    let e2eeKeysData = null;
    if (e2eeKeys && e2eeKeys.privateKeyBase64) {
      e2eeKeysData = e2eeKeys;
    } else {
      e2eeKeysData = await E2EEClient.loadKeys();
    }

    if (!e2eeKeysData?.privateKeyBase64) {
      return null;
    }

    const privateKeyPkcs8 = E2EEClient.base64ToArrayBuffer(e2eeKeysData.privateKeyBase64);
    return window.crypto.subtle.importKey(
      'pkcs8',
      privateKeyPkcs8,
      { name: 'X25519' },
      true,
      ['deriveBits']
    );
  };

  const getOtherPartyPublicKey = (isOwn) => {
    const keySource = isOwn ? activeContact?.e2eePublicKey : activeContact?.e2eePublicKey;
    if (!keySource || typeof keySource !== 'string') {
      return '';
    }

    if (keySource.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(keySource);
        if (parsed.key && typeof parsed.key === 'string') {
          return parsed.key;
        }
      } catch {
        return keySource;
      }
    }

    return keySource;
  };

  const decryptImageMessage = async (message, fileMessage, isOwn) => {
    if (!fileMessage?.url || !fileMessage?.encryption) {
      return;
    }

    if (decryptedImageMap[message.id]) {
      return;
    }

    markImageDecrypting(message.id);

    try {
      const privateKey = await getPrivateKey();
      if (!privateKey) {
        return;
      }

      const otherPublicKey = getOtherPartyPublicKey(isOwn);
      if (!otherPublicKey) {
        return;
      }

      const encryptedResponse = await fetch(fileMessage.url);
      const encryptedBuffer = await encryptedResponse.arrayBuffer();
      const decryptedBuffer = await E2EEClient.decryptFileBundle(
        privateKey,
        otherPublicKey,
        encryptedBuffer,
        fileMessage.encryption
      );

      const blob = new Blob([decryptedBuffer], { type: fileMessage.mimeType || 'image/*' });
      const blobUrl = URL.createObjectURL(blob);

      const previousUrl = imageBlobUrlsRef.current.get(message.id);
      if (previousUrl) {
        URL.revokeObjectURL(previousUrl);
      }
      imageBlobUrlsRef.current.set(message.id, blobUrl);

      setDecryptedImageMap((prev) => ({
        ...prev,
        [message.id]: {
          url: blobUrl,
          blob,
          name: fileMessage.name || 'image'
        }
      }));
    } catch (error) {
      console.error('[Chat] Image decrypt error:', error.message);
    } finally {
      unmarkImageDecrypting(message.id);
    }
  };

  const markGroupFileDecrypting = (messageId) => {
    setGroupDecryptingFileIds((prev) => {
      const next = new Set(prev);
      next.add(messageId);
      return next;
    });
  };

  const unmarkGroupFileDecrypting = (messageId) => {
    setGroupDecryptingFileIds((prev) => {
      const next = new Set(prev);
      next.delete(messageId);
      return next;
    });
  };

  const decryptGroupImageMessage = async (message, fileMessage) => {
    if (!fileMessage?.url || !fileMessage?.encryption?.iv) {
      return;
    }

    if (groupDecryptedFileMap[message.id]) {
      return;
    }

    const groupKey = groupKeyMap[activeGroupId];
    if (!groupKey) {
      return;
    }

    markGroupFileDecrypting(message.id);

    try {
      const encryptedResponse = await fetch(fileMessage.url);
      const encryptedBuffer = await encryptedResponse.arrayBuffer();
      const decryptedBuffer = await decryptGroupFileBuffer(groupKey, encryptedBuffer, fileMessage.encryption.iv);

      const blob = new Blob([decryptedBuffer], { type: fileMessage.mimeType || 'image/*' });
      const blobUrl = URL.createObjectURL(blob);

      const previousUrl = groupFileBlobUrlsRef.current.get(message.id);
      if (previousUrl) {
        URL.revokeObjectURL(previousUrl);
      }
      groupFileBlobUrlsRef.current.set(message.id, blobUrl);

      setGroupDecryptedFileMap((prev) => ({
        ...prev,
        [message.id]: {
          url: blobUrl,
          blob,
          name: fileMessage.name || 'image',
          mimeType: fileMessage.mimeType || 'image/*'
        }
      }));
    } catch (error) {
      console.error('[Groups] Image decrypt error:', error.message);
    } finally {
      unmarkGroupFileDecrypting(message.id);
    }
  };

  const downloadGroupFile = async (messageId, fileMessage) => {
    if (!fileMessage?.url || !fileMessage?.encryption?.iv) {
      return;
    }

    const cached = groupDecryptedFileMap[messageId];
    if (cached?.blob && cached?.url) {
      const link = document.createElement('a');
      link.href = cached.url;
      link.download = cached.name || 'file';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      return;
    }

    const groupKey = groupKeyMap[activeGroupId];
    if (!groupKey) {
      return;
    }

    markGroupFileDecrypting(messageId);

    try {
      const encryptedResponse = await fetch(fileMessage.url);
      const encryptedBuffer = await encryptedResponse.arrayBuffer();
      const decryptedBuffer = await decryptGroupFileBuffer(groupKey, encryptedBuffer, fileMessage.encryption.iv);
      const blob = new Blob([decryptedBuffer], { type: fileMessage.mimeType || 'application/octet-stream' });
      const blobUrl = URL.createObjectURL(blob);

      const previousUrl = groupFileBlobUrlsRef.current.get(messageId);
      if (previousUrl) {
        URL.revokeObjectURL(previousUrl);
      }
      groupFileBlobUrlsRef.current.set(messageId, blobUrl);

      setGroupDecryptedFileMap((prev) => ({
        ...prev,
        [messageId]: {
          url: blobUrl,
          blob,
          name: fileMessage.name || 'file',
          mimeType: fileMessage.mimeType || 'application/octet-stream'
        }
      }));

      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = fileMessage.name || 'file';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    } catch (error) {
      console.error('[Groups] File decrypt error:', error.message);
    } finally {
      unmarkGroupFileDecrypting(messageId);
    }
  };

  const openLightbox = (imageUrl) => {
    if (!imageUrl) {
      return;
    }
    setSelectedImage(imageUrl);
    setIsLightboxOpen(true);
  };

  const closeLightbox = () => {
    setIsLightboxOpen(false);
    setSelectedImage('');
  };

  const downloadDecryptedImage = (messageId) => {
    const entry = decryptedImageMap[messageId];
    if (!entry?.blob || !entry?.name) {
      return;
    }

    const link = document.createElement('a');
    link.href = entry.url;
    link.download = entry.name;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleFilePick = () => {
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
      fileInputRef.current.click();
    }
  };

  const handleFileChange = (event) => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }

    if (filePreviewUrl) {
      URL.revokeObjectURL(filePreviewUrl);
    }

    const isImage = file.type.startsWith('image/');
    setSelectedFile(file);
    setFilePreviewUrl(isImage ? URL.createObjectURL(file) : '');
  };

  const clearSelectedFile = () => {
    if (filePreviewUrl) {
      URL.revokeObjectURL(filePreviewUrl);
    }
    setFilePreviewUrl('');
    setSelectedFile(null);
  };

  const handleGroupFilePick = () => {
    if (groupFileInputRef.current) {
      groupFileInputRef.current.value = '';
      groupFileInputRef.current.click();
    }
  };

  const handleGroupFileChange = (event) => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }

    if (groupFilePreviewUrl) {
      URL.revokeObjectURL(groupFilePreviewUrl);
    }

    const isImage = file.type.startsWith('image/');
    setGroupSelectedFile(file);
    setGroupFilePreviewUrl(isImage ? URL.createObjectURL(file) : '');
  };

  const clearGroupSelectedFile = () => {
    if (groupFilePreviewUrl) {
      URL.revokeObjectURL(groupFilePreviewUrl);
    }
    setGroupFilePreviewUrl('');
    setGroupSelectedFile(null);
  };

  const importGroupKey = async (groupKey) => {
    if (!groupKey || typeof groupKey !== 'string') {
      return null;
    }
    const raw = E2EEClient.base64ToArrayBuffer(groupKey);
    return window.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  };

  const encryptGroupFileBuffer = async (groupKey, buffer) => {
    const key = await importGroupKey(groupKey);
    if (!key) {
      throw new Error('Group key is unavailable for file encryption');
    }
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buffer);
    return {
      encryptedBuffer: encrypted,
      iv: E2EEClient.arrayBufferToBase64(iv)
    };
  };

  const decryptGroupFileBuffer = async (groupKey, encryptedBuffer, ivBase64) => {
    const key = await importGroupKey(groupKey);
    if (!key) {
      throw new Error('Group key is unavailable for file decryption');
    }
    const iv = new Uint8Array(E2EEClient.base64ToArrayBuffer(ivBase64));
    return window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, encryptedBuffer);
  };

  const getEncryptionContext = async () => {
    let receiverPublicKey = activeContact.e2eePublicKey || user.e2eePublicKey;

    if (typeof receiverPublicKey !== 'string' || !receiverPublicKey.trim()) {
      setChatError('Cannot send encrypted message: Recipient has no E2EE keys.');
      return null;
    }

    if (receiverPublicKey.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(receiverPublicKey);
        if (parsed.key && typeof parsed.key === 'string') {
          receiverPublicKey = parsed.key;
        }
      } catch {
        // Ignore parse errors and use raw string
      }
    }

    const cleanedKey = receiverPublicKey
      .trim()
      .replace(/\s/g, '')
      .replace(/["']/g, '')
      .replace(/^data:[^,]+,/, '');

    const base64Pattern = /^[A-Za-z0-9+/\-_]*={0,2}$/;
    if (!cleanedKey || !base64Pattern.test(cleanedKey)) {
      setChatError('Cannot send encrypted message: Recipient public key is corrupted.');
      return null;
    }

    let e2eeKeysData = null;
    if (e2eeKeys && e2eeKeys.privateKeyBase64) {
      e2eeKeysData = e2eeKeys;
    } else {
      e2eeKeysData = await E2EEClient.loadKeys();
    }

    if (!e2eeKeysData?.privateKeyBase64) {
      setChatError('E2EE keys not found. Please generate E2EE keys in security settings.');
      return null;
    }

    const privateKeyPkcs8 = E2EEClient.base64ToArrayBuffer(e2eeKeysData.privateKeyBase64);
    const privateKey = await window.crypto.subtle.importKey(
      'pkcs8',
      privateKeyPkcs8,
      { name: 'X25519' },
      true,
      ['deriveBits']
    );

    return { privateKey, receiverPublicKey: cleanedKey };
  };

  const handleSendFile = async () => {
    if (!selectedFile || !activeContact) {
      return;
    }

    setChatError(null);
    setIsSendingFile(true);

    try {
      const context = await getEncryptionContext();
      if (!context) {
        return;
      }

      const { privateKey, receiverPublicKey } = context;
      const fileBuffer = await selectedFile.arrayBuffer();

      const encryptedBundle = await E2EEClient.encryptFileBundle(
        privateKey,
        receiverPublicKey,
        fileBuffer
      );

      const encryptedBlob = new Blob([encryptedBundle.encryptedFile], { type: 'application/octet-stream' });
      const uploadPayload = new FormData();
      uploadPayload.append('file', encryptedBlob, `${selectedFile.name}.enc`);

      const uploadResponse = await TeamChatAPI.uploadEncryptedFile(uploadPayload);
      const fileUrl = uploadResponse?.fileUrl || uploadResponse?.url || '';

      const fileMessage = {
        type: selectedFile.type.startsWith('image/') ? 'image' : 'file',
        name: selectedFile.name,
        mimeType: selectedFile.type || 'application/octet-stream',
        size: selectedFile.size,
        url: fileUrl,
        encryption: {
          keyAlgorithm: encryptedBundle.keyAlgorithm,
          fileAlgorithm: encryptedBundle.fileAlgorithm,
          fileIv: encryptedBundle.fileIv,
          wrappedKey: encryptedBundle.wrappedKey,
          wrappedKeyIv: encryptedBundle.wrappedKeyIv,
          wrappedKeySalt: encryptedBundle.wrappedKeySalt
        }
      };

      const filePayload = JSON.stringify(fileMessage);
      const senderPublicKey = getLocalPublicKeyBase64();
      if (!senderPublicKey) {
        setChatError('E2EE keys not found. Please generate E2EE keys in security settings.');
        return;
      }

      const receiverBundle = await E2EEClient.encrypt(privateKey, receiverPublicKey, filePayload);
      const senderBundle = await E2EEClient.encrypt(privateKey, senderPublicKey, filePayload);

      const fileBundlePayload = {
        type: 'double',
        senderPublicKey,
        receiverPublicKey,
        receiverBundle: normalizeBundle(receiverBundle),
        senderBundle: normalizeBundle(senderBundle)
      };

      const encodedBundle = `${E2EE_PREFIX}${toBase64Utf8(JSON.stringify(fileBundlePayload))}`;
      const signature = await E2EEClient.sign(privateKey, filePayload);

      const response = await TeamChatAPI.sendMessage(activeContact.id, encodedBundle, signature);
      setMessages((prevMessages) => [...prevMessages, response.message]);
      if (response?.message?.id) {
        setDecryptedMessagesMap((prevMap) => ({
          ...prevMap,
          [response.message.id]: filePayload
        }));
      }

      clearSelectedFile();
    } catch (error) {
      console.error('[Chat] File send error:', error);
      const userMessage = error.response?.data?.error || 'Unable to send encrypted file';
      setChatError(userMessage);
    } finally {
      setIsSendingFile(false);
    }
  };

  const getChatErrorMessage = (error, fallbackMessage, endpoint) => {
    if (!error.response) {
      return 'Chat service is unavailable. Please ensure the backend is running on port 5000.';
    }

    if (error.response.status === 404) {
      return fallbackMessage;
    }

    return error.response?.data?.error || fallbackMessage;
  };

  const needsSecuritySetup = !user?.mfaEnabled || !user?.biometricEnabled;
  // isE2eeSynced blocks messaging until the local public key is confirmed on the server
  const canAccessSecureMessaging = user?.mfaEnabled && user?.biometricEnabled && isE2eeSynced;

  const activeContactLabel = useMemo(() => {
    if (!activeContact) {
      return 'Select a contact';
    }

    return `${activeContact.firstName || ''} ${activeContact.lastName || ''}`.trim() || activeContact.email;
  }, [activeContact]);

  const userInitials = useMemo(() => {
    const firstInitial = user?.firstName?.trim()?.charAt(0) || '';
    const lastInitial = user?.lastName?.trim()?.charAt(0) || '';
    const fallback = user?.email?.trim()?.charAt(0) || '';
    return (firstInitial + lastInitial || fallback).toUpperCase();
  }, [user?.firstName, user?.lastName, user?.email]);

  const maskKey = (value) => {
    if (!value || typeof value !== 'string') {
      return 'Not available';
    }
    if (value.length <= 12) {
      return value;
    }
    return `${value.slice(0, 6)}...${value.slice(-4)}`;
  };

  const sortedContacts = useMemo(() => {
    if (!contacts.length) {
      return contacts;
    }

    const currentUserId = Number(user?.id);
    const lastMessageMap = new Map();

    messages.forEach((message) => {
      const senderId = Number(message.senderId);
      const receiverId = Number(message.receiverId);
      const otherId = senderId === currentUserId ? receiverId : senderId;
      const timestamp = new Date(message.timestamp).getTime();

      if (Number.isNaN(timestamp)) {
        return;
      }

      const existing = lastMessageMap.get(otherId) || 0;
      if (timestamp > existing) {
        lastMessageMap.set(otherId, timestamp);
      }
    });

    return contacts
      .map((contact, index) => ({
        contact,
        index,
        lastTimestamp: lastMessageMap.get(Number(contact.id)) || 0
      }))
      .sort((a, b) => {
        if (b.lastTimestamp !== a.lastTimestamp) {
          return b.lastTimestamp - a.lastTimestamp;
        }
        return a.index - b.index;
      })
      .map((entry) => entry.contact);
  }, [contacts, messages, user?.id]);

  useEffect(() => {
    if (!isSettingsOpen) {
      setShowKeys(false);
      return;
    }

    let publicKey = '';
    let privateKey = '';

    if (e2eeKeys?.publicKeyBase64) {
      publicKey = e2eeKeys.publicKeyBase64;
    } else {
      const storedPublicKey = localStorage.getItem('e2eePublicKey');
      if (storedPublicKey) {
        try {
          const parsed = JSON.parse(storedPublicKey);
          if (typeof parsed === 'string') {
            publicKey = parsed;
          } else if (parsed && typeof parsed === 'object') {
            publicKey = parsed.publicKeyBase64 || parsed.key || parsed.publicKey || '';
          }
        } catch {
          publicKey = storedPublicKey;
        }
      }
    }

    if (e2eeKeys?.privateKeyBase64) {
      privateKey = e2eeKeys.privateKeyBase64;
    } else {
      const cached = E2EEClient.getCachedKeys();
      privateKey = cached?.privateKeyBase64 || '';
    }

    setSecurityKeys({
      publicKey,
      privateKey
    });
  }, [isSettingsOpen, e2eeKeys]);

  useEffect(() => {
    const loadGroups = async () => {
      if (!canAccessSecureMessaging) {
        return;
      }

      setIsGroupsLoading(true);
      try {
        const response = await TeamChatAPI.getGroups();
        setGroups(response.groups || []);
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load groups', '/api/groups');
        setChatError(errorMessage);
      } finally {
        setIsGroupsLoading(false);
      }
    };

    loadGroups();
  }, [canAccessSecureMessaging]);

  useEffect(() => {
    const loadGroupKeys = async () => {
      if (!canAccessSecureMessaging) {
        return;
      }

      try {
        const response = await TeamChatAPI.getGroupKeys();
        const keys = response.keys || [];
        if (keys.length === 0) {
          console.warn('[Groups] No group keys returned for user');
        }
        const privateKey = await getPrivateKey();
        if (!privateKey) {
          return;
        }

        const decryptedKeys = {};
        for (const entry of keys) {
          if (!entry.encryptedGroupKey) {
            continue;
          }
          const cachedKey = getCachedGroupKey(entry.groupId);
          if (cachedKey) {
            decryptedKeys[entry.groupId] = cachedKey;
            continue;
          }
          try {
            const decodedBundle = decodeUPayload(entry.encryptedGroupKey);
            const bundle = JSON.parse(decodedBundle);
            const senderPublicKey = bundle.senderPublicKey || '';
            if (!senderPublicKey) {
              continue;
            }
            const groupKey = await E2EEClient.decryptGroupKeyForMember(privateKey, senderPublicKey, bundle);
            decryptedKeys[entry.groupId] = groupKey;
            setCachedGroupKey(entry.groupId, groupKey);
          } catch (error) {
            let diagnostics = {};
            try {
              const decodedBundle = decodeUPayload(entry.encryptedGroupKey);
              const parsed = JSON.parse(decodedBundle);
              diagnostics = {
                groupId: entry.groupId,
                hasSenderPublicKey: Boolean(parsed?.senderPublicKey),
                wrappedKeyValid: isValidBase64(parsed?.wrappedKey),
                wrappedKeyIvValid: isValidBase64(parsed?.wrappedKeyIv),
                wrappedKeySaltValid: isValidBase64(parsed?.wrappedKeySalt)
              };
            } catch {
              diagnostics = { groupId: entry.groupId };
            }
            console.warn('[Groups] Failed to decrypt group key:', error.message, diagnostics);
            clearCachedGroupKey(entry.groupId);
          }
        }

        setGroupKeyMap((prev) => ({ ...prev, ...decryptedKeys }));
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load group keys', '/api/groups/keys');
        setChatError(errorMessage);
      }
    };

    loadGroupKeys();
  }, [canAccessSecureMessaging, activeGroupId]);

  useEffect(() => {
    const hydrateActiveGroupKey = async () => {
      if (!activeGroupId || !canAccessSecureMessaging) {
        return;
      }

      if (groupKeyMap[activeGroupId]) {
        return;
      }

      // The server-stored wrapped key is the single source of truth. We deliberately
      // do NOT short-circuit on a localStorage-cached key here: a member whose state
      // was reset holds a stale, divergent cached key, and trusting it would mask the
      // "I cannot decrypt my real key" condition that must trigger self-healing
      // rotation on their next send. Always re-derive from the server bundle instead.
      try {
        const response = await TeamChatAPI.getGroupKeys();
        const keys = response.keys || [];
        const privateKey = await getPrivateKey();
        if (!privateKey) {
          return;
        }

        const nextKeys = { ...groupKeyMap };
        let decryptedAny = false;
        for (const entry of keys) {
          if (!entry.encryptedGroupKey) {
            continue;
          }
          try {
            const decodedBundle = decodeUPayload(entry.encryptedGroupKey);
            const bundle = JSON.parse(decodedBundle);
            if (!bundle?.senderPublicKey) {
              continue;
            }
            const groupKey = await E2EEClient.decryptGroupKeyForMember(privateKey, bundle.senderPublicKey, bundle);
            nextKeys[entry.groupId] = groupKey;
            decryptedAny = true;
            setCachedGroupKey(entry.groupId, groupKey);
          } catch (error) {
            console.warn('[Groups] Failed to decrypt group key:', error.message);
            clearCachedGroupKey(entry.groupId);
          }
        }

        // Only update state when a key was actually decrypted. Updating unconditionally
        // creates a new groupKeyMap reference every pass and — because groupKeyMap is a
        // dependency of this effect — re-fires it endlessly when a key cannot be decrypted,
        // spamming the console with "Failed to decrypt group key" warnings.
        if (decryptedAny) {
          setGroupKeyMap((prev) => ({ ...prev, ...nextKeys }));
        }
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load group keys', '/api/groups/keys');
        setChatError(errorMessage);
      }
    };

    hydrateActiveGroupKey();
  }, [activeGroupId, canAccessSecureMessaging, groupKeyMap]);

  useEffect(() => {
    const cached = E2EEClient.getCachedKeys();
    const storedPublicKey = localStorage.getItem('e2eePublicKey');
    let hasKeys = Boolean(cached?.publicKeyBase64 && cached?.privateKeyBase64);

    if (!hasKeys && storedPublicKey) {
      try {
        const parsedPublicKey = JSON.parse(storedPublicKey);
        hasKeys = Boolean(parsedPublicKey);
      } catch {
        hasKeys = Boolean(storedPublicKey);
      }
    }

    if (e2eeKeys?.publicKeyBase64 && e2eeKeys?.privateKeyBase64) {
      hasKeys = true;
    }

    setHasLocalE2eeKeys(hasKeys);
  }, [e2eeKeys]);

  // Key sync is now handled in useAuth.syncE2EEKeys before authentication completes.
  // isE2eeSynced prop is the authoritative gate — no post-mount generation needed here.

  useEffect(() => {
    const loadContacts = async () => {
      if (!canAccessSecureMessaging) {
        return;
      }

      setIsContactsLoading(true);
      setChatError(null);

      try {
        const response = await TeamChatAPI.getContacts();
        const fetchedContacts = response.contacts || [];
        const savedActiveContactId = localStorage.getItem(`activeChatContactId:${user.id}`);

        setContacts(fetchedContacts);
        if (fetchedContacts.length > 0) {
          const restoredActiveContact = fetchedContacts.find(
            (contact) => String(contact.id) === String(savedActiveContactId)
          );
          setActiveContact(restoredActiveContact || fetchedContacts[0]);
        } else {
          setActiveContact(null);
          setMessages([]);
        }
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load contacts right now', '/api/contacts');
        setChatError(errorMessage);
      } finally {
        setIsContactsLoading(false);
      }
    };

    loadContacts();
  }, [canAccessSecureMessaging, user.id]);

  useEffect(() => {
    if (activeContact) {
      localStorage.setItem(`activeChatContactId:${user.id}`, String(activeContact.id));
    }
  }, [activeContact, user.id]);

  useEffect(() => {
    const loadConversation = async () => {
      if (!canAccessSecureMessaging || !activeContact) {
        return;
      }

      setIsMessagesLoading(true);
      setChatError(null);

      try {
        const response = await TeamChatAPI.getConversation(activeContact.id);
        setMessages(response.messages || []);
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load conversation', `/api/messages/${activeContact.id}`);
        setChatError(errorMessage);
      } finally {
        setIsMessagesLoading(false);
      }
    };

    loadConversation();
  }, [activeContact, canAccessSecureMessaging]);

  useEffect(() => {
    const decryptMessages = async () => {
      if (!messages || messages.length === 0) {
        return;
      }

      try {
        // Get E2EE keys from prop or localStorage
        let e2eeKeysData = null;
        
        if (e2eeKeys && e2eeKeys.privateKeyBase64) {
          e2eeKeysData = e2eeKeys;
        } else {
          e2eeKeysData = await E2EEClient.loadKeys();
        }

        if (!e2eeKeysData || !e2eeKeysData.privateKeyBase64) {
          console.warn('[Chat] E2EE keys not found for decryption');
          return;
        }

        const privateKeyPkcs8 = E2EEClient.base64ToArrayBuffer(e2eeKeysData.privateKeyBase64);
        const privateKey = await window.crypto.subtle.importKey(
          'pkcs8',
          privateKeyPkcs8,
          { name: 'X25519' },
          true,
          ['deriveBits']
        );

        for (const message of messages) {
          if (decryptedMessagesMap[message.id] || pendingDecryptionsRef.current.has(message.id)) {
            continue;
          }

          const encryptedState = decryptMessage(message.content);
          if (!encryptedState.isEncrypted) {
            continue;
          }

          const senderPublicKey = getSenderPublicKeyForPayload(message, encryptedState.payload);

          if (!senderPublicKey) {
            setDecryptedMessagesMap((prevMap) => ({
              ...prevMap,
              [message.id]: KEY_LOST_MESSAGE
            }));
            continue;
          }

          const bundle = selectBundleForMessage(message, encryptedState.payload);
          if (!bundle) {
            setDecryptedMessagesMap((prevMap) => ({
              ...prevMap,
              [message.id]: KEY_LOST_MESSAGE
            }));
            continue;
          }

          pendingDecryptionsRef.current.add(message.id);

          (async () => {
            try {
              if (!encryptedState.payload) {
                return;
              }

              const plaintext = await E2EEClient.decrypt(privateKey, senderPublicKey, bundle);
              setDecryptedMessagesMap((prevMap) => ({
                ...prevMap,
                [message.id]: plaintext
              }));
            } catch (error) {
              console.warn('[Chat] Failed to decrypt message:', error.name, error.message);
              setDecryptedMessagesMap((prevMap) => ({
                ...prevMap,
                [message.id]: 'Decryption Error'
              }));
            } finally {
              pendingDecryptionsRef.current.delete(message.id);
            }
          })();
        }
      } catch (error) {
        console.error('[Chat] Decryption effect error:', error.message);
      }
    };

    decryptMessages();
  }, [messages, activeContact, user?.id, user?.e2eePublicKey, e2eeKeys]);

  useEffect(() => {
    if (!messages || messages.length === 0) {
      return;
    }

    messages.forEach((message) => {
      const decryptedContent = decryptedMessagesMap[message.id];
      if (!decryptedContent) {
        return;
      }

      const fileMessage = parseFileMessage(decryptedContent);
      if (!fileMessage || fileMessage.type !== 'image') {
        return;
      }

      if (decryptedImageMap[message.id] || decryptingImageIds.has(message.id)) {
        return;
      }

      const isOwn = Number(message.senderId) === Number(user?.id);
      decryptImageMessage(message, fileMessage, isOwn);
    });
  }, [messages, decryptedMessagesMap, decryptedImageMap, decryptingImageIds, user?.id]);

  // ── Silent group-key synchronization (background only, no UI surface) ───────
  // When an active member who already holds the group key views a group, any
  // member whose public key changed since their copy was wrapped (e.g. a new
  // device/session reset) is automatically re-issued the SAME group key,
  // re-wrapped to their current public key. Keeps the group readable for that
  // member going forward without re-keying or destroying anyone's history.
  const groupKeySyncRef = useRef(null);

  const syncGroupMemberKeys = async (groupId) => {
    try {
      const groupKey = groupKeyMap[groupId];
      if (!groupKey) {
        return; // only members who actually hold the key can re-wrap for others
      }

      const privateKey = await getPrivateKey();
      const ownPublicKey = getLocalPublicKeyBase64();
      if (!privateKey || !ownPublicKey) {
        return;
      }

      const details = await TeamChatAPI.getGroupDetails(groupId);
      const members = details.members || [];

      for (const member of members) {
        const currentPub = normalizePublicKey(member.e2eePublicKey);
        if (!currentPub) {
          continue;
        }

        let wrappedForPub = null;
        if (member.encryptedGroupKey) {
          try {
            const bundle = JSON.parse(decodeUPayload(member.encryptedGroupKey));
            wrappedForPub = normalizePublicKey(bundle.memberPublicKey);
          } catch {
            wrappedForPub = null; // legacy/unparseable bundle → re-wrap once
          }
        }

        if (wrappedForPub && wrappedForPub === currentPub) {
          continue; // this member's copy is already wrapped for their current key
        }

        // Re-wrap the SAME group key for the member's CURRENT public key.
        const rewrapped = await E2EEClient.encryptGroupKeyForMember(
          privateKey,
          member.e2eePublicKey,
          groupKey,
          ownPublicKey
        );
        await TeamChatAPI.rewrapMemberKey(
          groupId,
          member.id,
          encodeUBase64Payload(JSON.stringify(rewrapped))
        );
      }
    } catch {
      // Background sync — never surface anything to the UI.
    }
  };

  useEffect(() => {
    if (!activeGroupId || !groupKeyMap[activeGroupId]) {
      return;
    }
    if (groupKeySyncRef.current === activeGroupId) {
      return;
    }
    groupKeySyncRef.current = activeGroupId;
    syncGroupMemberKeys(activeGroupId);
  }, [activeGroupId, groupKeyMap]);

  useEffect(() => {
    if (!activeGroupId || !groupKeyMap[activeGroupId]) {
      return;
    }

    const loadGroupMessages = async () => {
      setIsMessagesLoading(true);
      try {
        const response = await TeamChatAPI.getGroupMessages(activeGroupId);
        const fetched = response.messages || [];
        setGroupMessages(fetched);

        const nextDecrypted = {};
        for (const message of fetched) {
          const raw = message.content;
          // System alerts and other plain-text messages don't carry the E2EE prefix — skip decryption
          if (typeof raw !== 'string' || !raw.trim().startsWith(E2EE_PREFIX)) {
            nextDecrypted[message.id] = raw || '';
            continue;
          }
          try {
            const decodedPayload = decodeUPayload(raw);
            const bundle = JSON.parse(decodedPayload);
            const plaintext = await E2EEClient.decryptWithGroupKey(groupKeyMap[activeGroupId], bundle);
            nextDecrypted[message.id] = plaintext;
          } catch {
            // Encrypted before this member's key change → unreadable with the
            // current key. Show a calm note instead of a harsh decryption error.
            nextDecrypted[message.id] = GROUP_KEY_CHANGED_MESSAGE;
          }
        }
        setGroupDecryptedMap(nextDecrypted);
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load group messages', `/api/groups/${activeGroupId}/messages`);
        setChatError(errorMessage);
      } finally {
        setIsMessagesLoading(false);
      }
    };

    loadGroupMessages();
  }, [activeGroupId, groupKeyMap]);

  useEffect(() => {
    if (!activeGroupId || !groupMessages.length) {
      return;
    }

    groupMessages.forEach((message) => {
      const decryptedContent = groupDecryptedMap[message.id];
      if (!decryptedContent) {
        return;
      }

      const fileMessage = parseFileMessage(decryptedContent);
      if (!fileMessage || fileMessage.type !== 'image') {
        return;
      }

      if (groupDecryptedFileMap[message.id] || groupDecryptingFileIds.has(message.id)) {
        return;
      }

      decryptGroupImageMessage(message, fileMessage);
    });
  }, [activeGroupId, groupMessages, groupDecryptedMap, groupDecryptedFileMap, groupDecryptingFileIds]);

  const handleResetGroupAccess = async () => {
    if (!activeGroupId) {
      return;
    }

    clearCachedGroupKey(activeGroupId);
    setChatError('Re-fetching group key. If it fails, ask the admin to re-invite you.');

    try {
      const response = await TeamChatAPI.getGroupKeys();
      const keys = response.keys || [];
      const privateKey = await getPrivateKey();
      if (!privateKey) {
        return;
      }

      const nextKeys = {};
      for (const entry of keys) {
        if (!entry.encryptedGroupKey) {
          continue;
        }
        try {
          const decodedBundle = decodeUPayload(entry.encryptedGroupKey);
          const bundle = JSON.parse(decodedBundle);
          if (!bundle?.senderPublicKey) {
            continue;
          }
          const groupKey = await E2EEClient.decryptGroupKeyForMember(privateKey, bundle.senderPublicKey, bundle);
          nextKeys[entry.groupId] = groupKey;
          setCachedGroupKey(entry.groupId, groupKey);
        } catch (error) {
          console.warn('[Groups] Failed to decrypt group key:', error.message);
          clearCachedGroupKey(entry.groupId);
        }
      }

      setGroupKeyMap((prev) => ({ ...prev, ...nextKeys }));
    } catch (error) {
      const errorMessage = getChatErrorMessage(error, 'Unable to load group keys', '/api/groups/keys');
      setChatError(errorMessage);
    }
  };

  useEffect(() => {
    if (!activeGroupId) {
      return;
    }

    if (groupKeyMap[activeGroupId]) {
      setChatError(null);
    }
  }, [activeGroupId, groupKeyMap]);

  useEffect(() => {
    const loadGroupMembers = async () => {
      if (!activeGroupId) {
        setGroupMembers([]);
        return;
      }

      setIsGroupMembersLoading(true);
      try {
        const response = await TeamChatAPI.getGroupDetails(activeGroupId);
        const members = response.members || [];
        setGroupMembers(members);
        setGroups((prev) => prev.map((group) => (
          group.id === activeGroupId
            ? { ...group, memberCount: response.memberCount ?? members.length }
            : group
        )));
      } catch (error) {
        const errorMessage = getChatErrorMessage(error, 'Unable to load group members', `/api/groups/${activeGroupId}`);
        setChatError(errorMessage);
      } finally {
        setIsGroupMembersLoading(false);
      }
    };

    loadGroupMembers();
  }, [activeGroupId]);

  const activeGroup = useMemo(() => groups.find((group) => group.id === activeGroupId), [groups, activeGroupId]);
  const groupAdminId = activeGroup?.creator_id ?? activeGroup?.createdBy;

  const groupMediaItems = useMemo(() => {
    if (!groupMessages.length) {
      return [];
    }

    return groupMessages
      .map((message) => {
        const decryptedContent = groupDecryptedMap[message.id];
        const fileMessage = parseFileMessage(decryptedContent);
        if (!fileMessage || fileMessage.type !== 'image') {
          return null;
        }
        const decryptedFile = groupDecryptedFileMap[message.id];
        return {
          id: message.id,
          name: fileMessage.name,
          url: decryptedFile?.url || '',
          senderId: message.senderId
        };
      })
      .filter(Boolean);
  }, [groupMessages, groupDecryptedMap, groupDecryptedFileMap]);

  const groupLinks = useMemo(() => {
    if (!groupMessages.length) {
      return [];
    }

    const urlPattern = /(https?:\/\/[^\s]+)/g;
    const links = [];

    groupMessages.forEach((message) => {
      const decryptedContent = groupDecryptedMap[message.id];
      if (!decryptedContent || typeof decryptedContent !== 'string') {
        return;
      }

      const matches = decryptedContent.match(urlPattern) || [];
      matches.forEach((url) => {
        links.push({ id: `${message.id}-${url}`, url, senderId: message.senderId });
      });
    });

    return links;
  }, [groupMessages, groupDecryptedMap]);

  const formatJoinDate = (value) => {
    if (!value) {
      return 'N/A';
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return 'N/A';
    }
    return date.toLocaleDateString();
  };

  const refreshGroupMembers = async () => {
    if (!activeGroupId) {
      return;
    }

    const response = await TeamChatAPI.getGroupDetails(activeGroupId);
    const members = response.members || [];
    setGroupMembers(members);
    setGroups((prev) => prev.map((group) => (
      group.id === activeGroupId
        ? { ...group, memberCount: response.memberCount ?? members.length }
        : group
    )));
  };

  const handleOpenAddMember = () => {
    setIsAddMemberOpen(true);
    setMemberSearchQuery('');
    setMemberSearchResults([]);
    setMemberSearchError(null);
  };

  const handleSearchGroupMembers = async (event) => {
    event.preventDefault();
    const query = memberSearchQuery.trim();
    if (!query) {
      setMemberSearchResults([]);
      setMemberSearchError('Enter an email or name to search.');
      return;
    }

    setIsMemberSearchLoading(true);
    setMemberSearchError(null);
    try {
      const response = await TeamChatAPI.searchUsers(query);
      const results = response.users || [];
      const memberIds = new Set((groupMembers || []).map((member) => Number(member.id)));
      const filtered = results.filter((user) => !memberIds.has(Number(user.id)));
      setMemberSearchResults(filtered);
    } catch (error) {
      const errorMessage = getChatErrorMessage(error, 'Unable to search users', '/api/users/search');
      setMemberSearchError(errorMessage);
      setMemberSearchResults([]);
    } finally {
      setIsMemberSearchLoading(false);
    }
  };

  const handleRekeyGroup = async () => {
    if (!activeGroupId) {
      return;
    }

    try {
      setIsMemberActionLoading(true);
      const privateKey = await getPrivateKey();
      if (!privateKey) {
        setChatError('E2EE keys not found. Please generate E2EE keys first.');
        return;
      }

      const senderPublicKey = getLocalPublicKeyBase64();
      if (!senderPublicKey) {
        setChatError('Public key not found. Please generate E2EE keys first.');
        return;
      }

      const newGroupKeyBase64 = await E2EEClient.generateGroupKey();
      const membersResponse = await TeamChatAPI.getGroupDetails(activeGroupId);
      const members = membersResponse.members || [];

      const memberKeys = [];
      for (const member of members) {
        const memberPubKey = normalizePublicKey(member.e2eePublicKey || senderPublicKey);
        const bundle = await E2EEClient.encryptGroupKeyForMember(
          privateKey,
          memberPubKey,
          newGroupKeyBase64,
          senderPublicKey
        );
        memberKeys.push({
          userId: member.id,
          encryptedGroupKey: encodeUBase64Payload(JSON.stringify(bundle))
        });
      }

      await TeamChatAPI.rekeyGroup(activeGroupId, { members: memberKeys });
      setGroupKeyMap((prev) => ({ ...prev, [activeGroupId]: newGroupKeyBase64 }));
      setCachedGroupKey(activeGroupId, newGroupKeyBase64);
      setChatError(null);
    } catch (error) {
      const errorMessage = error.response?.data?.error || 'Failed to re-key group';
      setChatError(errorMessage);
    } finally {
      setIsMemberActionLoading(false);
    }
  };

  const handleAddMember = async (member) => {
    if (!activeGroupId || !member?.id) {
      return;
    }

    const isAdmin = Number(user?.id) === Number(groupAdminId);
    if (!isAdmin) {
      return;
    }

    const groupKey = groupKeyMap[activeGroupId];
    if (!groupKey) {
      setChatError('Group key not available. Please re-open the group.');
      return;
    }

    try {
      setIsMemberActionLoading(true);
      const privateKey = await getPrivateKey();
      if (!privateKey) {
        setChatError('E2EE keys not found. Please generate E2EE keys first.');
        return;
      }

      const senderPublicKey = getLocalPublicKeyBase64();
      if (!senderPublicKey) {
        setChatError('Public key not found. Please generate E2EE keys first.');
        return;
      }

      const memberPublicKey = normalizePublicKey(member.e2eePublicKey);
      if (!memberPublicKey) {
        setChatError('Member has no E2EE public key.');
        return;
      }

      const bundle = await E2EEClient.encryptGroupKeyForMember(
        privateKey,
        memberPublicKey,
        groupKey,
        senderPublicKey
      );
      const encryptedGroupKey = encodeUBase64Payload(JSON.stringify(bundle));

      await TeamChatAPI.addGroupMember(activeGroupId, {
        userId: member.id,
        encryptedGroupKey
      });

      await refreshGroupMembers();
      setMemberSearchResults((prev) => prev.filter((entry) => Number(entry.id) !== Number(member.id)));
    } catch (error) {
      const errorMessage = error.response?.data?.error || 'Unable to add member';
      setMemberSearchError(errorMessage);
    } finally {
      setIsMemberActionLoading(false);
    }
  };

  const handleRemoveMember = async (memberId) => {
    if (!activeGroupId || !memberId) {
      return;
    }

    try {
      setIsMemberActionLoading(true);
      await TeamChatAPI.removeGroupMember(activeGroupId, memberId);
      await refreshGroupMembers();
      if (Number(memberId) === Number(user?.id)) {
        setActiveGroupId(null);
        setIsGroupInfoOpen(false);
      }
    } catch (error) {
      const errorMessage = error.response?.data?.error || 'Unable to remove member';
      setChatError(errorMessage);
    } finally {
      setIsMemberActionLoading(false);
    }
  };

  const handleLeaveGroup = async () => {
    if (!activeGroupId) {
      return;
    }

    try {
      setIsMemberActionLoading(true);
      await TeamChatAPI.leaveGroup(activeGroupId);
      setGroups((prev) => prev.filter((group) => Number(group.id) !== Number(activeGroupId)));
      setGroupMembers([]);
      setActiveGroupId(null);
      setIsGroupInfoOpen(false);
    } catch (error) {
      const errorMessage = error.response?.data?.error || 'Unable to leave group';
      setChatError(errorMessage);
    } finally {
      setIsMemberActionLoading(false);
    }
  };

  const handleDeleteGroup = async () => {
    if (!activeGroupId) {
      return;
    }

    const confirmed = window.confirm('Delete this group for all members? This action cannot be undone.');
    if (!confirmed) {
      return;
    }

    try {
      setIsMemberActionLoading(true);
      await TeamChatAPI.deleteGroup(activeGroupId);
      setGroups((prev) => prev.filter((group) => Number(group.id) !== Number(activeGroupId)));
      setGroupMembers([]);
      setActiveGroupId(null);
      setIsGroupInfoOpen(false);
      setGroupMessages([]);
      setGroupDecryptedMap({});
    } catch (error) {
      const errorMessage = error.response?.data?.error || 'Unable to delete group';
      setChatError(errorMessage);
    } finally {
      setIsMemberActionLoading(false);
    }
  };

  useEffect(() => {
    const socket = socketRef.current;
    if (!socket) {
      return;
    }

    groups.forEach((group) => {
      socket.emit('join_room', `group_${group.id}`);
    });
  }, [groups]);

  useEffect(() => {
    const socket = socketRef.current;
    if (!socket || !activeGroupId) {
      return;
    }

    socket.emit('join_group', activeGroupId);
    socket.emit('join_room', `group_${activeGroupId}`);
  }, [activeGroupId]);

  useEffect(() => {
    const socket = socketRef.current;
    if (!socket) {
      return;
    }

    const handler = async (payload) => {
      if (!payload?.groupId) {
        return;
      }

      if (Number(payload.senderId) === Number(user?.id)) {
        return;
      }

      if (Number(payload.groupId) !== Number(activeGroupId)) {
        return;
      }

      if (!groupKeyMap[payload.groupId]) {
        setGroupMessages((prev) => (prev.some((message) => message.id === payload.id) ? prev : [...prev, payload]));
        return;
      }

      const rawContent = payload.content;
      // System alerts and plain-text messages don't carry the E2EE prefix — render directly
      if (typeof rawContent !== 'string' || !rawContent.trim().startsWith(E2EE_PREFIX)) {
        setGroupDecryptedMap((prev) => ({ ...prev, [payload.id]: rawContent || '' }));
        setGroupMessages((prev) => (prev.some((m) => m.id === payload.id) ? prev : [...prev, payload]));
        return;
      }
      try {
        const decodedPayload = decodeUPayload(rawContent);
        const bundle = JSON.parse(decodedPayload);
        const plaintext = await E2EEClient.decryptWithGroupKey(groupKeyMap[payload.groupId], bundle);
        setGroupDecryptedMap((prev) => ({ ...prev, [payload.id]: plaintext }));
        setGroupMessages((prev) => (prev.some((m) => m.id === payload.id) ? prev : [...prev, payload]));
      } catch {
        setGroupDecryptedMap((prev) => ({ ...prev, [payload.id]: GROUP_KEY_CHANGED_MESSAGE }));
        setGroupMessages((prev) => (prev.some((m) => m.id === payload.id) ? prev : [...prev, payload]));
      }
    };

    const handleKeyRotated = async (payload) => {
      const gid = Number(payload?.groupId);
      if (!gid) {
        return;
      }
      try {
        clearCachedGroupKey(gid);
        const response = await TeamChatAPI.getGroupKeys();
        const keys = response.keys || [];
        const privateKey = await getPrivateKey();
        if (!privateKey) {
          return;
        }
        const entry = keys.find((k) => Number(k.groupId) === gid);
        if (!entry?.encryptedGroupKey) {
          return;
        }
        const bundle = JSON.parse(decodeUPayload(entry.encryptedGroupKey));
        if (!bundle?.senderPublicKey) {
          return;
        }
        const groupKey = await E2EEClient.decryptGroupKeyForMember(privateKey, bundle.senderPublicKey, bundle);
        setCachedGroupKey(gid, groupKey);
        groupKeySyncRef.current = null; // allow the silent re-sync to run against the rotated key
        // Updating the key re-runs the group-message loader, which re-decrypts the
        // whole thread (including the just-arrived message) under the new key.
        setGroupKeyMap((prev) => ({ ...prev, [gid]: groupKey }));
      } catch {
        // Ignore — the key will be recovered on next group open.
      }
    };

    socket.on('new_group_message', handler);
    socket.on('group_key_rotated', handleKeyRotated);
    return () => {
      socket.off('new_group_message', handler);
      socket.off('group_key_rotated', handleKeyRotated);
    };
  }, [groupKeyMap]);

  useEffect(() => {
    const socket = socketRef.current;
    if (!socket) {
      return;
    }

    const handleMembersUpdated = async (payload) => {
      if (!payload?.groupId || Number(payload.groupId) !== Number(activeGroupId)) {
        return;
      }

      try {
        await refreshGroupMembers();
      } catch {
        // Ignore transient refresh errors during socket updates.
      }
    };

    const handleGroupDeleted = (payload) => {
      if (!payload?.groupId) {
        return;
      }

      const deletedGroupId = Number(payload.groupId);
      setGroups((prev) => prev.filter((group) => Number(group.id) !== deletedGroupId));
      if (Number(activeGroupId) === deletedGroupId) {
        setActiveGroupId(null);
        setGroupMembers([]);
        setIsGroupInfoOpen(false);
        setGroupMessages([]);
        setGroupDecryptedMap({});
      }
    };

    const handleGroupLeftOrRemoved = (payload) => {
      if (!payload?.groupId) {
        return;
      }

      const affectedGroupId = Number(payload.groupId);
      setGroups((prev) => prev.filter((group) => Number(group.id) !== affectedGroupId));
      if (Number(activeGroupId) === affectedGroupId) {
        setActiveGroupId(null);
        setGroupMembers([]);
        setIsGroupInfoOpen(false);
      }
    };

    socket.on('group_members_updated', handleMembersUpdated);
    socket.on('group_deleted', handleGroupDeleted);
    socket.on('group_left', handleGroupLeftOrRemoved);
    socket.on('group_removed', handleGroupLeftOrRemoved);

    return () => {
      socket.off('group_members_updated', handleMembersUpdated);
      socket.off('group_deleted', handleGroupDeleted);
      socket.off('group_left', handleGroupLeftOrRemoved);
      socket.off('group_removed', handleGroupLeftOrRemoved);
    };
  }, [activeGroupId]);

  useEffect(() => {
    const socket = socketRef.current;
    if (!socket) {
      return;
    }

    const handler = async (payload) => {
      if (!payload?.senderId || !payload?.receiverId) {
        return;
      }

      const encryptedState = decryptMessage(payload.content || '');
      if (!encryptedState.isEncrypted || !encryptedState.payload) {
        setMessages((prev) => [...prev, payload]);
        return;
      }

      try {
        const privateKey = await getPrivateKey();
        if (!privateKey) {
          setDecryptedMessagesMap((prevMap) => ({
            ...prevMap,
            [payload.id]: KEY_LOST_MESSAGE
          }));
          setMessages((prev) => [...prev, payload]);
          return;
        }

        const senderPublicKey = getSenderPublicKeyForPayload(payload, encryptedState.payload);
        if (!senderPublicKey) {
          setDecryptedMessagesMap((prevMap) => ({
            ...prevMap,
            [payload.id]: KEY_LOST_MESSAGE
          }));
          setMessages((prev) => [...prev, payload]);
          return;
        }

        const bundle = selectBundleForMessage(payload, encryptedState.payload);
        if (!bundle) {
          setDecryptedMessagesMap((prevMap) => ({
            ...prevMap,
            [payload.id]: KEY_LOST_MESSAGE
          }));
          setMessages((prev) => [...prev, payload]);
          return;
        }

        const plaintext = await E2EEClient.decrypt(privateKey, senderPublicKey, bundle);
        setDecryptedMessagesMap((prevMap) => ({
          ...prevMap,
          [payload.id]: plaintext
        }));
        setMessages((prev) => [...prev, payload]);
      } catch (error) {
        console.warn('[Chat] Failed to decrypt message:', error.name, error.message);
        setDecryptedMessagesMap((prevMap) => ({
          ...prevMap,
          [payload.id]: 'Decryption Error'
        }));
        setMessages((prev) => [...prev, payload]);
      }
    };

    const handleDeleted = (payload) => {
      if (!payload?.id) {
        return;
      }
      setMessages((prev) => prev.filter((m) => Number(m.id) !== Number(payload.id)));
    };

    socket.on('private_message', handler);
    socket.on('message_deleted', handleDeleted);
    return () => {
      socket.off('private_message', handler);
      socket.off('message_deleted', handleDeleted);
    };
  }, [user?.id, activeContact]);

  const handleDeleteMessage = async (messageId) => {
    if (!window.confirm('Delete this message for everyone? This cannot be undone.')) {
      return;
    }
    try {
      await TeamChatAPI.deleteMessage(messageId);
      // Optimistically remove locally; the socket event also clears it for the other party.
      setMessages((prev) => prev.filter((m) => Number(m.id) !== Number(messageId)));
    } catch (error) {
      setChatError(getChatErrorMessage(error, 'Failed to delete message', '/api/messages'));
    }
  };

  const handleSendMessage = async (event) => {
    if (event?.preventDefault) {
      event.preventDefault();
    }

    if (activeGroupId) {
      const trimmedMessage = chatInput.trim();
      if (!trimmedMessage && !groupSelectedFile) {
        return;
      }

      let groupKey = groupKeyMap[activeGroupId];
      let newGroupKeyShares = null;

      try {
        setIsSendingMessage(true);

        // Self-healing rotation: if we cannot decrypt our own group key (our state
        // was reset and our wrapped copy is locked to an old public key), generate a
        // BRAND-NEW group key, wrap it for every current member, and carry the new
        // shares with this message so the backend rotates the whole group atomically.
        if (!groupKey) {
          const healPrivateKey = await getPrivateKey();
          const healPublicKey = getLocalPublicKeyBase64();
          if (!healPrivateKey || !healPublicKey) {
            setChatError('E2EE keys not found. Please generate E2EE keys in security settings.');
            return;
          }

          const rotatedKey = await E2EEClient.generateGroupKey();
          const details = await TeamChatAPI.getGroupDetails(Number(activeGroupId));
          const members = details.members || [];
          const shares = [];
          for (const member of members) {
            if (!normalizePublicKey(member.e2eePublicKey)) {
              continue;
            }
            const wrapped = await E2EEClient.encryptGroupKeyForMember(
              healPrivateKey,
              member.e2eePublicKey,
              rotatedKey,
              healPublicKey
            );
            shares.push({
              userId: member.id,
              encryptedGroupKey: encodeUBase64Payload(JSON.stringify(wrapped))
            });
          }

          groupKey = rotatedKey;
          newGroupKeyShares = shares;
          setCachedGroupKey(activeGroupId, rotatedKey);
          setGroupKeyMap((prev) => ({ ...prev, [activeGroupId]: rotatedKey }));
        }

        if (groupSelectedFile) {
          const fileBuffer = await groupSelectedFile.arrayBuffer();
          const encryptedResult = await encryptGroupFileBuffer(groupKey, fileBuffer);
          const encryptedBlob = new Blob([encryptedResult.encryptedBuffer], { type: 'application/octet-stream' });
          const uploadPayload = new FormData();
          uploadPayload.append('file', encryptedBlob, `${groupSelectedFile.name}.enc`);

          const uploadResponse = await TeamChatAPI.uploadGroupFile(Number(activeGroupId), uploadPayload);
          const fileUrl = uploadResponse?.fileUrl || uploadResponse?.url || '';

          const fileMessage = {
            type: groupSelectedFile.type.startsWith('image/') ? 'image' : 'file',
            name: groupSelectedFile.name,
            mimeType: groupSelectedFile.type || 'application/octet-stream',
            size: groupSelectedFile.size,
            url: fileUrl,
            encryption: {
              algorithm: 'AES-256-GCM',
              iv: encryptedResult.iv
            }
          };

          const filePayload = JSON.stringify(fileMessage);
          const encryptedBundle = await E2EEClient.encryptWithGroupKey(groupKey, filePayload);
          if (!encryptedBundle || !encryptedBundle.ciphertext) {
            throw new Error('Group encryption failed');
          }

          const payload = encodeUBase64Payload(JSON.stringify(encryptedBundle));
          const privateKey = await getPrivateKey();
          const signature = privateKey ? await E2EEClient.sign(privateKey, filePayload) : null;

          const response = await TeamChatAPI.sendGroupMessage(Number(activeGroupId), payload, signature, newGroupKeyShares);
          setGroupMessages((prev) => [...prev, response.message]);
          setGroupDecryptedMap((prev) => ({
            ...prev,
            [response.message.id]: filePayload
          }));
          clearGroupSelectedFile();
          setChatInput('');
          return;
        }

        const encryptedBundle = await E2EEClient.encryptWithGroupKey(groupKey, trimmedMessage);
        if (!encryptedBundle || !encryptedBundle.ciphertext) {
          throw new Error('Group encryption failed');
        }
        const payload = encodeUBase64Payload(JSON.stringify(encryptedBundle));
        const privateKey = await getPrivateKey();
        const signature = privateKey ? await E2EEClient.sign(privateKey, trimmedMessage) : null;

        const response = await TeamChatAPI.sendGroupMessage(Number(activeGroupId), payload, signature, newGroupKeyShares);
        setGroupMessages((prev) => [...prev, response.message]);
        setGroupDecryptedMap((prev) => ({
          ...prev,
          [response.message.id]: trimmedMessage
        }));
        setChatInput('');
      } catch (error) {
        const userMessage = error.response?.data?.error || 'Unable to send group message';
        setChatError(userMessage);
      } finally {
        setIsSendingMessage(false);
      }
      return;
    }

    if (selectedFile) {
      await handleSendFile();
      return;
    }

    const trimmedMessage = chatInput.trim();
    if (!trimmedMessage) {
      return;
    }

    if (!activeContact) {
      setChatError('Select a contact before sending a message');
      return;
    }

    try {
      setChatError(null);
      setIsSendingMessage(true);

      // Validate receiver's public key EARLY
      let receiverPublicKey = activeContact.e2eePublicKey || user.e2eePublicKey;
      
      // Type check: ensure it's a string
      if (typeof receiverPublicKey !== 'string' || !receiverPublicKey.trim()) {
        setChatError('Cannot send encrypted message: Recipient has no E2EE keys.');
        console.warn('[Chat] Invalid recipient public key type or empty:', typeof receiverPublicKey);
        return;
      }

      // **CRITICAL FIX**: Extract the actual key from JSON-wrapped format
      // Database might store: {"algorithm":"X25519", "format":"spki", "key":"MCowB..."}
      // We need to extract the .key property
      if (receiverPublicKey.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(receiverPublicKey);
          if (parsed.key && typeof parsed.key === 'string') {
            receiverPublicKey = parsed.key;
          }
        } catch (parseError) {
          console.warn('[Chat] Failed to parse JSON-wrapped key, treating as raw Base64');
        }
      }

      // Check for placeholder text (not a real key)
      if (receiverPublicKey.includes('No Key Generated') || 
          receiverPublicKey.includes('No Key') ||
          receiverPublicKey.length < 20) {
        setChatError('Cannot send encrypted message: Recipient has no E2EE keys.');
        console.warn('[Chat] Recipient public key appears invalid (too short or placeholder)');
        return;
      }

      // Clean and sanitize the key (more forgiving approach)
      let cleanedKey = receiverPublicKey
        .trim()                           // Remove leading/trailing whitespace
        .replace(/\s/g, '')               // Remove all internal whitespace
        .replace(/["']/g, '')             // Remove any quotes (single or double)
        .replace(/^data:[^,]+,/, '');     // Remove data-URI prefix if present
      
      // Validate base64 format (more forgiving - allow standard base64 chars)
      // Base64 uses: A-Z a-z 0-9 + / and = for padding
      // Also allow some URL-safe variants: - _ (in case key was encoded differently)
      const base64Pattern = /^[A-Za-z0-9+/\-_]*={0,2}$/;
      
      if (!cleanedKey || !base64Pattern.test(cleanedKey)) {
        setChatError('Cannot send encrypted message: Recipient public key is corrupted.');
        console.warn('[Chat] Recipient public key contains invalid base64 characters', {
          raw: receiverPublicKey.substring(0, 50),
          cleaned: cleanedKey.substring(0, 50),
          matches: base64Pattern.test(cleanedKey)
        });
        return;
      }

      // Get E2EE keys from prop or localStorage
      let e2eeKeysData = null;
      
      // First try the e2eeKeys prop (loaded on startup from useAuth)
      if (e2eeKeys && e2eeKeys.privateKeyBase64) {
        e2eeKeysData = e2eeKeys;
      } else {
        // Fallback to the encrypted IndexedDB vault (decrypts in memory)
        e2eeKeysData = await E2EEClient.loadKeys();
      }

      if (!e2eeKeysData || !e2eeKeysData.privateKeyBase64) {
        setChatError('E2EE keys not found. Please generate E2EE keys in security settings.');
        return;
      }

      // Import the private key from base64
      const privateKeyPkcs8 = E2EEClient.base64ToArrayBuffer(e2eeKeysData.privateKeyBase64);
      const privateKey = await window.crypto.subtle.importKey(
        'pkcs8',
        privateKeyPkcs8,
        { name: 'X25519' },
        true,
        ['deriveBits']
      );

      // Import the receiver's public key
      // Note: receiverPublicKey already validated above, just use it directly
      if (!receiverPublicKey) {
        setChatError('Unable to encrypt: receiver public key not found');
        return;
      }

      const senderPublicKey = getLocalPublicKeyBase64();
      if (!senderPublicKey) {
        setChatError('E2EE keys not found. Please generate E2EE keys in security settings.');
        return;
      }

      // Encrypt two copies so sender and receiver can both decrypt
      const receiverBundle = await E2EEClient.encrypt(privateKey, receiverPublicKey, trimmedMessage);
      const senderBundle = await E2EEClient.encrypt(privateKey, senderPublicKey, trimmedMessage);

      const messageBundlePayload = {
        type: 'double',
        senderPublicKey,
        receiverPublicKey,
        receiverBundle: normalizeBundle(receiverBundle),
        senderBundle: normalizeBundle(senderBundle)
      };

      const encodedBundle = `${E2EE_PREFIX}${toBase64Utf8(JSON.stringify(messageBundlePayload))}`;

      // Sign the plaintext message
      const signature = await E2EEClient.sign(privateKey, trimmedMessage);

      // Send encrypted bundle + signature to backend
      const response = await TeamChatAPI.sendMessage(activeContact.id, encodedBundle, signature);
      setMessages((prevMessages) => [...prevMessages, response.message]);
      if (response?.message?.id) {
        setDecryptedMessagesMap((prevMap) => ({
          ...prevMap,
          [response.message.id]: trimmedMessage
        }));
      }
      setChatInput('');
    } catch (error) {
      console.error('[Chat] Send error:', error);

      // Provide user-friendly error messages
      let userMessage = 'Unable to send message';
      
      if (error.message?.includes('base64')) {
        userMessage = 'Encryption failed: Recipient public key is corrupted. Try refreshing the page.';
      } else if (error.message?.includes('atob')) {
        userMessage = 'Encryption failed: Invalid key format. Please refresh the page.';
      } else if (error.message?.includes('No E2EE')) {
        userMessage = 'Cannot send encrypted message: Recipient has no E2EE keys.';
      } else if (error.response?.status === 404) {
        userMessage = 'Message endpoint not found. Ensure backend is running.';
      } else if (error.response?.data?.error) {
        userMessage = error.response.data.error;
      }

      setChatError(userMessage);
    } finally {
      setIsSendingMessage(false);
    }
  };

  const handleSearchUsers = async (event) => {
    event.preventDefault();

    const query = searchQuery.trim();
    if (!query) {
      setHasSearched(false);
      setSearchResults([]);
      setSearchError(null);
      return;
    }

    setIsSearchLoading(true);
    setSearchError(null);
    setHasSearched(true);

    try {
      const response = await TeamChatAPI.searchUsers(query);
      setSearchResults(response.users || []);
    } catch (error) {
      const errorMessage = getChatErrorMessage(error, 'Unable to search users', '/api/users/search');
      setSearchError(errorMessage);
      setSearchResults([]);
    } finally {
      setIsSearchLoading(false);
    }
  };

  const handleAddContact = async (contactId) => {
    try {
      setSearchError(null);
      await TeamChatAPI.addContact(contactId);
      const response = await TeamChatAPI.getContacts();
      const refreshedContacts = response.contacts || [];
      setContacts(refreshedContacts);

      const addedContact = refreshedContacts.find((contact) => Number(contact.id) === Number(contactId));
      if (addedContact) {
        setActiveContact(addedContact);
      }
    } catch (error) {
      const errorMessage = getChatErrorMessage(error, 'Unable to add contact', '/api/contacts');
      setSearchError(errorMessage);
    }
  };

  const isAlreadyContact = (contactId) => {
    return contacts.some((contact) => Number(contact.id) === Number(contactId));
  };

  const toggleGroupMember = (userId) => {
    setSelectedGroupMembers((prev) => {
      const next = new Set(prev);
      if (next.has(userId)) {
        next.delete(userId);
      } else {
        next.add(userId);
      }
      return next;
    });
  };

  const normalizePublicKey = (publicKey) => {
    if (!publicKey || typeof publicKey !== 'string') {
      return '';
    }

    if (publicKey.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(publicKey);
        if (parsed.key && typeof parsed.key === 'string') {
          return parsed.key;
        }
      } catch {
        return publicKey;
      }
    }

    return publicKey;
  };

  const getLocalPublicKeyBase64 = () => {
    if (e2eeKeys?.publicKeyBase64) {
      return e2eeKeys.publicKeyBase64;
    }

    const cached = E2EEClient.getCachedKeys();
    if (cached?.publicKeyBase64) {
      return cached.publicKeyBase64;
    }

    const storedPublicKey = localStorage.getItem('e2eePublicKey');
    if (storedPublicKey) {
      try {
        const parsedPublicKey = JSON.parse(storedPublicKey);
        return typeof parsedPublicKey === 'string' ? parsedPublicKey : storedPublicKey;
      } catch {
        return storedPublicKey;
      }
    }

    return '';
  };

  const handleCreateGroup = async () => {
    const name = groupName.trim();
    if (!name) {
      setChatError('Group name is required');
      return;
    }

    if (!selectedGroupMembers.size) {
      setChatError('Select at least one member');
      return;
    }

    setIsCreatingGroup(true);
    setChatError(null);

    try {
      const privateKey = await getPrivateKey();
      if (!privateKey) {
        setChatError('E2EE keys not found. Please generate E2EE keys first.');
        return;
      }

      const senderPublicKeyBase64 = getLocalPublicKeyBase64();
      if (!senderPublicKeyBase64) {
        setChatError('Public key not found. Please generate E2EE keys first.');
        return;
      }

      const groupKeyBase64 = await E2EEClient.generateGroupKey();
      const members = [];

      const creatorBundle = await E2EEClient.encryptGroupKeyForMember(
        privateKey,
        senderPublicKeyBase64,
        groupKeyBase64,
        senderPublicKeyBase64
      );
      members.push({
        userId: user.id,
        encryptedGroupKey: encodeUBase64Payload(JSON.stringify(creatorBundle))
      });

      for (const contact of contacts) {
        if (!selectedGroupMembers.has(Number(contact.id))) {
          continue;
        }

        const memberPublicKey = normalizePublicKey(contact.e2eePublicKey);
        if (!memberPublicKey) {
          setChatError(`Missing E2EE key for ${contact.email}`);
          return;
        }

        const memberBundle = await E2EEClient.encryptGroupKeyForMember(
          privateKey,
          memberPublicKey,
          groupKeyBase64,
          senderPublicKeyBase64
        );
        members.push({
          userId: contact.id,
          encryptedGroupKey: encodeUBase64Payload(JSON.stringify(memberBundle))
        });
      }

      const response = await TeamChatAPI.createGroup({
        name,
        description: groupDescription.trim(),
        members
      });

      const newGroup = {
        id: response.group.id,
        name: response.group.name,
        description: response.group.description,
        members,
        memberCount: members.length
      };

      setGroupKeyMap((prev) => ({ ...prev, [newGroup.id]: groupKeyBase64 }));
      setCachedGroupKey(newGroup.id, groupKeyBase64);
      setGroups((prev) => [newGroup, ...prev]);
      setActiveGroupId(newGroup.id);
      setActiveContact(null);
      setGroupName('');
      setGroupDescription('');
      setSelectedGroupMembers(new Set());
      setIsGroupModalOpen(false);
    } catch (error) {
      const message = error.response?.data?.error || 'Unable to create group';
      setChatError(message);
    } finally {
      setIsCreatingGroup(false);
    }
  };

  const formatTimestamp = (rawTimestamp) => {
    if (!rawTimestamp) {
      return '';
    }

    const date = new Date(rawTimestamp);
    if (Number.isNaN(date.getTime())) {
      return '';
    }

    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  const getLastMessagePreview = (contactId) => {
    if (!contactId || !messages.length) {
      return '';
    }

    const contactMessages = messages.filter((message) => (
      (Number(message.senderId) === Number(user.id) && Number(message.receiverId) === Number(contactId))
      || (Number(message.receiverId) === Number(user.id) && Number(message.senderId) === Number(contactId))
    ));

    if (!contactMessages.length) {
      return '';
    }

    const lastMessage = contactMessages[contactMessages.length - 1];
    const content = decryptedMessagesMap[lastMessage.id] || lastMessage.content || '';
    const decrypted = typeof content === 'string' ? content : '';
    const senderLabel = Number(lastMessage.senderId) === Number(user?.id)
      ? 'You'
      : `${activeContact?.firstName || ''} ${activeContact?.lastName || ''}`.trim() || activeContact?.email || 'Contact';

    const fileMessage = parseFileMessage(decrypted);
    if (fileMessage?.type === 'image') {
      return `📷 ${senderLabel} sent a photo`;
    }
    if (fileMessage?.type === 'file') {
      return `📎 ${senderLabel} sent a file`;
    }

    const previewText = decrypted.length > 38 ? `${decrypted.slice(0, 38)}...` : decrypted;
    return previewText ? `💬 ${senderLabel}: ${previewText}` : '';
  };

  const formatPublicKeyPreview = (publicKey) => {
    const fallback = 'No Key Generated';

    if (!publicKey) {
      return fallback;
    }

    if (typeof publicKey === 'string') {
      return publicKey.slice(0, 50);
    }

    if (typeof publicKey === 'number' || typeof publicKey === 'boolean') {
      return String(publicKey).slice(0, 50);
    }

    try {
      const serialized = JSON.stringify(publicKey);
      return serialized ? serialized.slice(0, 50) : fallback;
    } catch {
      return fallback;
    }
  };

  if (!user) {
    return (
      <Container className="mt-5">
        <Alert variant="warning">Please log in first</Alert>
      </Container>
    );
  }

  const isSecurityReady = Boolean(user?.mfaEnabled && user?.biometricEnabled && hasLocalE2eeKeys && isE2eeSynced);

  if (!isSecurityReady) {
    return (
      <Container fluid className="p-0">
        <div className="d-flex flex-column align-items-center justify-content-center vh-100" style={{ background: '#efeae2' }}>
          <Card className="shadow-sm" style={{ maxWidth: 560, width: '90%' }}>
            <Card.Body className="text-center">
              <h4 className="mb-2">Security setup required</h4>
              <p className="text-muted mb-4">
                Complete MFA and passkey setup, then generate your E2EE keys before accessing chat.
              </p>
              <div className="d-flex flex-column gap-2">
                {!user?.mfaEnabled && (
                  <Button variant="warning" onClick={onMFASetup}>
                    🔒 Setup MFA
                  </Button>
                )}
                {!user?.biometricEnabled && (
                  <Button variant="success" onClick={onBiometricSetup}>
                    👆 Setup Passkey
                  </Button>
                )}
                {user?.mfaEnabled && user?.biometricEnabled && !hasLocalE2eeKeys && (
                  <div className="text-muted small">Waiting for E2EE key generation...</div>
                )}
                <Button variant="outline-secondary" onClick={() => setIsSettingsOpen(true)}>
                  ⚙️ Open Security Settings
                </Button>
              </div>
            </Card.Body>
          </Card>
        </div>

        <Modal
          show={isSettingsOpen}
          onHide={() => setIsSettingsOpen(false)}
          centered
          size="lg"
        >
          <Modal.Header closeButton>
            <Modal.Title>Security Settings</Modal.Title>
          </Modal.Header>
          <Modal.Body>
            <Tabs defaultActiveKey="security" className="mb-3">
              <Tab eventKey="security" title="Security">
                <div className="settings-section">
                  <div className="settings-row">
                    <div>
                      <div className="settings-label">MFA Status</div>
                      <div className="settings-subtext">Time-based one-time password</div>
                    </div>
                    <div className="d-flex align-items-center gap-2">
                      <Badge bg={user?.mfaEnabled ? 'success' : 'secondary'}>
                        {user?.mfaEnabled ? 'Enabled' : 'Not enabled'}
                      </Badge>
                      {!user?.mfaEnabled && (
                        <Button size="sm" variant="warning" onClick={onMFASetup}>
                          Setup MFA
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="settings-row">
                    <div>
                      <div className="settings-label">Passkey Status</div>
                      <div className="settings-subtext">Biometric or WebAuthn device</div>
                    </div>
                    <div className="d-flex align-items-center gap-2">
                      <Badge bg={user?.biometricEnabled ? 'success' : 'secondary'}>
                        {user?.biometricEnabled ? 'Linked' : 'Not linked'}
                      </Badge>
                      <Button size="sm" variant="warning" onClick={onBiometricSetup}>
                        {user?.biometricEnabled ? 'Re-register' : 'Register Passkey'}
                      </Button>
                    </div>
                  </div>
                </div>

                <div className="settings-section">
                  <div className="d-flex justify-content-between align-items-center">
                    <div className="settings-label">E2EE Keys</div>
                    <Button size="sm" variant="outline-secondary" onClick={() => setShowKeys((prev) => !prev)}>
                      {showKeys ? 'Hide' : 'Show'}
                    </Button>
                  </div>
                  <div className="settings-block">
                    <div className="settings-label">Public Key</div>
                    <div className="settings-code">{showKeys ? (securityKeys.publicKey || 'No public key stored.') : maskKey(securityKeys.publicKey)}</div>
                  </div>
                  <div className="settings-block">
                    <div className="settings-label">Private Key</div>
                    <div className="settings-code">{showKeys ? (securityKeys.privateKey || 'No private key stored.') : maskKey(securityKeys.privateKey)}</div>
                  </div>
                </div>
              </Tab>
            </Tabs>
          </Modal.Body>
          <Modal.Footer className="justify-content-between">
            <div className="text-muted small">Security transparency enabled.</div>
            <Button variant="outline-danger" onClick={onLogout}>
              🚪 Logout
            </Button>
          </Modal.Footer>
        </Modal>
      </Container>
    );
  }

  return (
    <Container fluid className="p-0 premium-dashboard">
      <div className="d-flex vh-100 premium-shell">
        <aside className="d-flex flex-column premium-sidebar" style={{ width: '32%', minWidth: 350, maxWidth: 420 }}>
          <div className="d-flex align-items-center gap-3 px-3 py-3" style={{ borderBottom: '1px solid #2a3040' }}>
            <div style={{ width: 44, height: 44, borderRadius: '50%', background: '#25d366', color: '#0b141a', fontWeight: 700, display: 'grid', placeItems: 'center' }}>
              {userInitials || 'U'}
            </div>
            <div className="flex-grow-1">
              <div className="sidebar-item-title">{user?.firstName || 'Secure User'}</div>
              <div className="small sidebar-item-subtitle">{user?.email || 'Connected'}</div>
            </div>
            <button
              className="chat-icon-btn"
              onClick={() => setIsSettingsOpen(true)}
              title="Settings"
            >
              ⚙
            </button>
          </div>

          <div className="px-3 py-2" style={{ borderBottom: '1px solid #2a3040' }}>
            <Form onSubmit={handleSearchUsers}>
              <Form.Control
                type="text"
                placeholder="Search or start new chat"
                value={searchQuery}
                onChange={(event) => setSearchQuery(event.target.value)}
                style={{ borderRadius: 999, background: '#182331', color: '#e9edef', border: '1px solid #2a3942' }}
              />
            </Form>
          </div>

          <div className="sidebar-tab-nav">
            <button
              className={`sidebar-tab-btn${sidebarTab === 'contacts' ? ' active' : ''}`}
              onClick={() => setSidebarTab('contacts')}
            >
              Contacts
            </button>
            <button
              className={`sidebar-tab-btn${sidebarTab === 'groups' ? ' active' : ''}`}
              onClick={() => setSidebarTab('groups')}
            >
              Groups
            </button>
          </div>

          <div className="flex-grow-1 overflow-auto">
            {searchError && (
              <Alert variant="warning" className="m-3 py-2" style={{ fontSize: 12 }}>
                {searchError}
              </Alert>
            )}

            {hasSearched && (
              <div>
                <div className="sidebar-section-label">Search Results</div>
                {searchResults.length === 0 ? (
                  <div className="sidebar-empty-hint">No users matched your search.</div>
                ) : (
                  <div>
                    {searchResults.map((result) => {
                      const displayName = `${result.firstName || ''} ${result.lastName || ''}`.trim() || result.email;
                      const alreadyAdded = isAlreadyContact(result.id);
                      const initials = displayName.slice(0, 2).toUpperCase();
                      return (
                        <div key={result.id} className="sidebar-contact-row">
                          <div className="sidebar-contact-avatar">{initials}</div>
                          <div className="flex-grow-1">
                            <div className="sidebar-contact-name">{displayName}</div>
                            <div className="sidebar-contact-sub">{result.email}</div>
                          </div>
                          <Button
                            size="sm"
                            variant={alreadyAdded ? 'outline-secondary' : 'outline-success'}
                            style={{ fontSize: 11, padding: '3px 10px' }}
                            onClick={() => {
                              if (alreadyAdded) {
                                const existingContact = contacts.find((c) => Number(c.id) === Number(result.id));
                                if (existingContact) { setActiveContact(existingContact); setSidebarTab('contacts'); }
                                return;
                              }
                              handleAddContact(result.id);
                            }}
                          >
                            {alreadyAdded ? 'Chat' : 'Add'}
                          </Button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {sidebarTab === 'groups' ? (
              <div>
                <div className="d-flex align-items-center justify-content-between pe-3">
                  <div className="sidebar-section-label">Groups</div>
                  <Button
                    size="sm"
                    style={{ fontSize: 11, padding: '3px 10px', background: 'transparent', border: '1px solid #fd7e14', color: '#fd7e14', borderRadius: 6 }}
                    onClick={() => setIsGroupModalOpen(true)}
                  >
                    + New
                  </Button>
                </div>
                {isGroupsLoading ? (
                  <div className="sidebar-empty-hint">Loading groups...</div>
                ) : groups.length === 0 ? (
                  <div className="sidebar-empty-hint">No groups yet. Create one to get started.</div>
                ) : (
                  groups.map((group) => {
                    const isActive = activeGroupId === group.id;
                    const gInitials = (group.name || 'GR').slice(0, 2).toUpperCase();
                    return (
                      <div
                        key={group.id}
                        className={`sidebar-contact-row${isActive ? ' active' : ''}`}
                        onClick={() => { setActiveGroupId(group.id); setActiveContact(null); }}
                      >
                        <div className="sidebar-group-avatar">{gInitials}</div>
                        <div className="flex-grow-1">
                          <div className="sidebar-contact-name">{group.name}</div>
                          <div className="sidebar-contact-sub">{group.memberCount ?? group.members?.length ?? 0} members</div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            ) : (
              <div>
                <div className="sidebar-section-label">Contacts</div>
                {isContactsLoading ? (
                  <div className="sidebar-empty-hint">Loading contacts...</div>
                ) : sortedContacts.length === 0 ? (
                  <div className="sidebar-empty-hint">Use search above to add contacts.</div>
                ) : (
                  sortedContacts.map((contact) => {
                    const displayName = `${contact.firstName || ''} ${contact.lastName || ''}`.trim() || contact.email;
                    const initials = `${contact.firstName?.charAt(0) || ''}${contact.lastName?.charAt(0) || ''}`
                      .trim().toUpperCase() || contact.email?.charAt(0)?.toUpperCase() || 'U';
                    const lastPreview = getLastMessagePreview(contact.id);
                    const isActive = activeContact?.id === contact.id;
                    return (
                      <div
                        key={contact.id}
                        className={`sidebar-contact-row${isActive ? ' active' : ''}`}
                        onClick={() => { setActiveContact(contact); setActiveGroupId(null); }}
                      >
                        <div className="sidebar-contact-avatar">{initials}</div>
                        <div className="flex-grow-1">
                          <div className="sidebar-contact-name">{displayName}</div>
                          <div className="sidebar-contact-sub">{lastPreview || 'No messages yet'}</div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        </aside>

        <section className="d-flex flex-column flex-grow-1 premium-chat-surface">
          {activeContact ? (
            <>
              <div className="chat-header-premium d-flex align-items-center justify-content-between px-4 py-3">
                <div className="d-flex align-items-center gap-3">
                  <div className="chat-header-avatar">
                    {`${activeContact.firstName?.charAt(0) || ''}${activeContact.lastName?.charAt(0) || ''}`.toUpperCase() || activeContact.email?.charAt(0)?.toUpperCase() || 'U'}
                  </div>
                  <div>
                    <div className="chat-header-name">{activeContactLabel}</div>
                    <div className="chat-header-sub">Direct Message · End-to-End Encrypted</div>
                  </div>
                </div>
                <div className="d-flex align-items-center gap-2">
                  <Badge bg="success" style={{ fontSize: 10 }}>E2EE</Badge>
                  <button className="chat-icon-btn" onClick={() => setIsGroupInfoOpen((v) => !v)} title="Contact Info">
                    ⋮
                  </button>
                </div>
              </div>

              {chatError && (
                <Alert variant="warning" className="m-3">
                  {chatError}
                </Alert>
              )}

              <div className="flex-grow-1 overflow-auto px-4 py-4 chat-scroll-surface">
                {isMessagesLoading ? (
                  <div className="text-muted">Loading conversation...</div>
                ) : messages.length === 0 ? (
                  <div className="text-muted">No messages yet. Start a secure conversation.</div>
                ) : (
                  messages.map((message) => {
                    const isOwn = Number(message.senderId) === Number(user.id);
                    const decryptedContent = ensurePrivateDecryption(message);
                    const fileMessage = parseFileMessage(decryptedContent);
                    const decryptedImage = decryptedImageMap[message.id];
                    const isDecryptingImage = decryptingImageIds.has(message.id);
                    const isDecryptionWarning = decryptedContent === 'Decryption Error' || decryptedContent?.startsWith?.('Key lost:');

                    return (
                      <div key={message.id} className={`message-row ${isOwn ? 'message-row-own' : 'message-row-other'}`}>
                        <div className={`message-bubble ${isOwn ? 'message-bubble-own' : 'message-bubble-other'} ${isDecryptionWarning ? 'message-bubble-warning' : ''}`}>
                          {fileMessage ? (
                            <div style={{ fontSize: 13 }}>
                              <div style={{ fontWeight: 600 }}>{fileMessage.name}</div>
                              <div className="text-muted" style={{ fontSize: 11 }}>
                                {Math.round((fileMessage.size || 0) / 1024)} KB · {fileMessage.mimeType || 'file'}
                              </div>
                              {fileMessage.type === 'image' ? (
                                <div style={{ marginTop: 8 }}>
                                  {decryptedImage?.url ? (
                                    <img
                                      src={decryptedImage.url}
                                      alt={fileMessage.name}
                                      style={{ maxWidth: 250, borderRadius: 8, cursor: 'zoom-in' }}
                                      onClick={() => openLightbox(decryptedImage.url)}
                                    />
                                  ) : (
                                    <div className="text-muted" style={{ fontSize: 12 }}>
                                      {isDecryptingImage ? 'Decrypting image...' : 'Preparing image...'}
                                    </div>
                                  )}
                                  <div style={{ marginTop: 6, fontSize: 12 }}>
                                    {decryptedImage?.url ? (
                                      <Button
                                        variant="link"
                                        className="p-0"
                                        onClick={() => downloadDecryptedImage(message.id)}
                                      >
                                        ⬇ Download image
                                      </Button>
                                    ) : null}
                                  </div>
                                </div>
                              ) : fileMessage.url ? (
                                <div style={{ marginTop: 8 }}>
                                  <a href={fileMessage.url} target="_blank" rel="noreferrer">Download encrypted file</a>
                                </div>
                              ) : (
                                <div className="text-muted" style={{ marginTop: 8, fontSize: 11 }}>
                                  Upload pending
                                </div>
                              )}
                            </div>
                          ) : (
                            <div style={{ fontSize: 13, color: '#f8f9fa' }}>{decryptedContent}</div>
                          )}
                          <div className="d-flex justify-content-end align-items-center" style={{ fontSize: 10, color: '#d9dee5', marginTop: 4 }}>
                            {isOwn && (
                              <button
                                type="button"
                                onClick={() => handleDeleteMessage(message.id)}
                                title="Delete for everyone"
                                style={{ background: 'none', border: 'none', color: '#d9dee5', cursor: 'pointer', fontSize: 12, marginRight: 8, padding: 0, lineHeight: 1 }}
                              >
                                🗑
                              </button>
                            )}
                            <span>{formatTimestamp(message.timestamp)}</span>
                            {isOwn && <span style={{ marginLeft: 6, color: '#53bdeb' }}>✓✓</span>}
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {selectedFile && (
                <div className="px-3 py-2" style={{ background: '#121821', borderTop: '1px solid #202d3c' }}>
                  <div className="d-flex align-items-center gap-3">
                    {filePreviewUrl ? (
                      <img
                        src={filePreviewUrl}
                        alt={selectedFile.name}
                        style={{ width: 48, height: 48, borderRadius: 8, objectFit: 'cover' }}
                      />
                    ) : (
                      <div style={{ width: 48, height: 48, borderRadius: 8, background: '#2a3942', color: '#e9edef', display: 'grid', placeItems: 'center' }}>
                        FILE
                      </div>
                    )}
                    <div className="flex-grow-1">
                      <div style={{ fontWeight: 600 }}>{selectedFile.name}</div>
                      <div className="text-muted" style={{ fontSize: 12 }}>
                        {Math.round(selectedFile.size / 1024)} KB
                      </div>
                    </div>
                    <Button variant="outline-secondary" size="sm" onClick={clearSelectedFile}>
                      Remove
                    </Button>
                  </div>
                </div>
              )}
              <Form onSubmit={handleSendMessage} className="d-flex align-items-center gap-2 px-3 py-2 chat-input-bar">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/jpeg,image/png,application/pdf,.pdf,.doc,.docx"
                  onChange={handleFileChange}
                  style={{ display: 'none' }}
                />
                <Button
                  type="button"
                  variant="outline-secondary"
                  className="chat-attach-btn"
                  onClick={handleFilePick}
                  disabled={!activeContact || isSendingFile || isSendingMessage}
                >
                  📎
                </Button>
                <div className="chat-compose-group flex-grow-1">
                  <Form.Control
                    className="chat-input-field"
                    type="text"
                    placeholder={activeContact ? 'Type a message' : 'Select a contact to start chatting'}
                    value={chatInput}
                    onChange={(event) => setChatInput(event.target.value)}
                    disabled={!activeContact || isSendingFile}
                  />
                  <Button type="submit" variant="warning" className="chat-send-btn" disabled={!activeContact || isSendingFile || isSendingMessage}>
                    Send
                  </Button>
                </div>
              </Form>
            </>
          ) : activeGroupId ? (
            <>
              <div className="chat-header-premium d-flex align-items-center justify-content-between px-4 py-3">
                <div className="d-flex align-items-center gap-3">
                  <div className="chat-header-avatar chat-header-avatar--group">
                    {(groups.find((g) => g.id === activeGroupId)?.name || 'GR').slice(0, 2).toUpperCase()}
                  </div>
                  <div>
                    <div className="chat-header-name">{groups.find((g) => g.id === activeGroupId)?.name || 'Group'}</div>
                    <div className="chat-header-sub">
                      Group · {groups.find((g) => g.id === activeGroupId)?.name || 'Group'}
                    </div>
                  </div>
                </div>
                <div className="d-flex align-items-center gap-2">
                  <Badge bg="success" style={{ fontSize: 10 }}>E2EE</Badge>
                  <button className="chat-icon-btn" onClick={() => setIsGroupInfoOpen((v) => !v)} title="Group Info">
                    ⋮
                  </button>
                </div>
              </div>

              {!groupKeyMap[activeGroupId] && (
                <Alert variant="warning" className="m-3 mb-0">
                  Group key unavailable — cannot encrypt messages.
                  <div className="d-flex gap-2 mt-2 flex-wrap">
                    {Number(user?.id) === Number(groupAdminId) && (
                      <Button size="sm" variant="warning" disabled={isMemberActionLoading} onClick={handleRekeyGroup}>
                        {isMemberActionLoading ? 'Re-keying…' : 'Fix: Re-key Group'}
                      </Button>
                    )}
                    <Button size="sm" variant="outline-secondary" onClick={handleResetGroupAccess}>
                      Retry Decrypt
                    </Button>
                  </div>
                </Alert>
              )}

              {chatError && (
                <Alert variant="warning" className="m-3">
                  {chatError}
                </Alert>
              )}

              <div className="flex-grow-1 overflow-auto px-4 py-4 chat-scroll-surface">
                {isMessagesLoading ? (
                  <div className="text-muted">Loading group messages...</div>
                ) : groupMessages.length === 0 ? (
                  <div className="text-muted">No messages yet. Start the group conversation.</div>
                ) : (
                  groupMessages.map((message) => {
                    const isOwn = Number(message.senderId) === Number(user.id);
                    const decryptedContent = groupDecryptedMap[message.id] || '[Encrypted]';
                    const fileMessage = parseFileMessage(decryptedContent);
                    const decryptedFile = groupDecryptedFileMap[message.id];
                    const isDecryptingFile = groupDecryptingFileIds.has(message.id);
                    const isDecryptionWarning = decryptedContent === 'Decryption Error' || decryptedContent === GROUP_KEY_CHANGED_MESSAGE || decryptedContent?.startsWith?.('Key lost:');
                    return (
                      <div key={message.id} className={`message-row ${isOwn ? 'message-row-own' : 'message-row-other'}`}>
                        <div className={`message-bubble ${isOwn ? 'message-bubble-own' : 'message-bubble-other'} ${isDecryptionWarning ? 'message-bubble-warning' : ''}`}>
                          {!isOwn && message.senderName && (
                            <div style={{ fontSize: 11, fontWeight: 600, marginBottom: 4 }}>{message.senderName}</div>
                          )}
                          {fileMessage ? (
                            <div style={{ fontSize: 13 }}>
                              <div style={{ fontWeight: 600 }}>{fileMessage.name}</div>
                              <div className="text-muted" style={{ fontSize: 11 }}>
                                {Math.round((fileMessage.size || 0) / 1024)} KB · {fileMessage.mimeType || 'file'}
                              </div>
                              {fileMessage.type === 'image' ? (
                                <div style={{ marginTop: 8 }}>
                                  {decryptedFile?.url ? (
                                    <img
                                      src={decryptedFile.url}
                                      alt={fileMessage.name}
                                      style={{ maxWidth: 250, borderRadius: 8, cursor: 'zoom-in' }}
                                      onClick={() => openLightbox(decryptedFile.url)}
                                    />
                                  ) : (
                                    <div className="text-muted" style={{ fontSize: 12 }}>
                                      {isDecryptingFile ? 'Decrypting image...' : 'Preparing image...'}
                                    </div>
                                  )}
                                  <div style={{ marginTop: 6, fontSize: 12 }}>
                                    {decryptedFile?.url ? (
                                      <Button
                                        variant="link"
                                        className="p-0"
                                        onClick={() => downloadGroupFile(message.id, fileMessage)}
                                      >
                                        ⬇ Download image
                                      </Button>
                                    ) : null}
                                  </div>
                                </div>
                              ) : fileMessage.url ? (
                                <div style={{ marginTop: 8 }}>
                                  <Button
                                    variant="link"
                                    className="p-0"
                                    onClick={() => downloadGroupFile(message.id, fileMessage)}
                                  >
                                    ⬇ Download file
                                  </Button>
                                </div>
                              ) : (
                                <div className="text-muted" style={{ marginTop: 8, fontSize: 11 }}>
                                  Upload pending
                                </div>
                              )}
                            </div>
                          ) : (
                            <div style={{ fontSize: 13, color: '#f8f9fa' }}>{decryptedContent}</div>
                          )}
                          <div className="d-flex justify-content-end align-items-center" style={{ fontSize: 10, color: '#d9dee5', marginTop: 4 }}>
                            <span>{formatTimestamp(message.timestamp)}</span>
                            {isOwn && <span style={{ marginLeft: 6, color: '#53bdeb' }}>✓✓</span>}
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {groupSelectedFile && (
                <div className="px-3 py-2" style={{ background: '#121821', borderTop: '1px solid #202d3c' }}>
                  <div className="d-flex align-items-center gap-3">
                    {groupFilePreviewUrl ? (
                      <img
                        src={groupFilePreviewUrl}
                        alt={groupSelectedFile.name}
                        style={{ width: 48, height: 48, borderRadius: 8, objectFit: 'cover' }}
                      />
                    ) : (
                      <div style={{ width: 48, height: 48, borderRadius: 8, background: '#2a3942', color: '#e9edef', display: 'grid', placeItems: 'center' }}>
                        FILE
                      </div>
                    )}
                    <div className="flex-grow-1">
                      <div style={{ fontWeight: 600 }}>{groupSelectedFile.name}</div>
                      <div className="text-muted" style={{ fontSize: 12 }}>
                        {Math.round(groupSelectedFile.size / 1024)} KB
                      </div>
                    </div>
                    <Button variant="outline-secondary" size="sm" onClick={clearGroupSelectedFile}>
                      Remove
                    </Button>
                  </div>
                </div>
              )}

              <Form onSubmit={handleSendMessage} className="d-flex align-items-center gap-2 px-3 py-2 chat-input-bar">
                <input
                  ref={groupFileInputRef}
                  type="file"
                  accept="image/jpeg,image/png,application/pdf,.pdf,.doc,.docx"
                  onChange={handleGroupFileChange}
                  style={{ display: 'none' }}
                />
                <Button
                  type="button"
                  variant="outline-secondary"
                  className="chat-attach-btn"
                  onClick={handleGroupFilePick}
                  disabled={!activeGroupId || isSendingMessage}
                >
                  📎
                </Button>
                <div className="chat-compose-group flex-grow-1">
                  <Form.Control
                    className="chat-input-field"
                    type="text"
                    placeholder={`Type a message to ${groups.find((group) => group.id === activeGroupId)?.name || 'this group'}...`}
                    value={chatInput}
                    onChange={(event) => setChatInput(event.target.value)}
                  />
                  <Button
                    type="submit"
                    variant="warning"
                    className="chat-send-btn"
                    disabled={isSendingMessage}
                    onClick={handleSendMessage}
                  >
                    Send
                  </Button>
                </div>
              </Form>
            </>
          ) : (
            <div className="d-flex flex-column align-items-center justify-content-center flex-grow-1 text-center" style={{ color: '#6b7280' }}>
              <div style={{ fontSize: 42, marginBottom: 12 }}>📱</div>
              <div style={{ fontWeight: 600, fontSize: 18 }}>Keep your phone connected</div>
              <div style={{ maxWidth: 360, marginTop: 8 }}>
                Select a contact to start an end-to-end encrypted conversation.
              </div>
            </div>
          )}
        </section>

        {isGroupInfoOpen && (activeGroup || activeContact) && (
          <aside className="premium-info-panel">
            <div className="info-panel-header">
              <span className="info-panel-title">{activeGroup ? 'Group Info' : 'Contact Info'}</span>
              <button className="info-panel-close" onClick={() => setIsGroupInfoOpen(false)}>✕</button>
            </div>
            <div className="info-panel-body">
              <div className="info-panel-group-header">
                <div className="info-panel-group-avatar">
                  {activeGroup
                    ? (activeGroup.name || 'GR').slice(0, 2).toUpperCase()
                    : `${activeContact?.firstName?.charAt(0) || ''}${activeContact?.lastName?.charAt(0) || ''}`.toUpperCase() || 'U'}
                </div>
                <div className="info-panel-group-name">
                  {activeGroup ? activeGroup.name : `${activeContact?.firstName || ''} ${activeContact?.lastName || ''}`.trim() || activeContact?.email}
                </div>
                <div className="info-panel-group-sub">
                  {activeGroup ? `Group · ${activeGroup.name}` : activeContact?.email}
                </div>
              </div>

              {activeGroup && (
                <div className="info-panel-section">
                  <div className="info-panel-section-label">Members</div>
                  {isGroupMembersLoading ? (
                    <div className="sidebar-empty-hint">Loading members...</div>
                  ) : groupMembers.length === 0 ? (
                    <div className="sidebar-empty-hint">No members loaded.</div>
                  ) : (
                    groupMembers.map((member) => {
                      const isSelf = Number(member.id) === Number(user?.id);
                      const isAdmin = Number(member.id) === Number(groupAdminId);
                      const canRemove = Number(user?.id) === Number(groupAdminId) && !isSelf;
                      const displayName = `${member.firstName || ''} ${member.lastName || ''}`.trim() || member.email;
                      const initials = displayName.slice(0, 2).toUpperCase();
                      return (
                        <div key={member.id} className={`info-panel-member-row${isSelf ? ' info-panel-self-row' : ''}`}>
                          <div className={`info-panel-member-avatar${isSelf ? ' info-panel-member-avatar--self' : ''}`}>
                            {initials}
                          </div>
                          <div className="flex-grow-1">
                            <div className={`info-panel-member-name${isSelf ? ' info-panel-member-name--self' : ''}`}>
                              {isSelf ? `You${isAdmin ? ' (Admin)' : ''}` : displayName}
                            </div>
                            <div className="info-panel-member-email">{member.email}</div>
                          </div>
                          {canRemove && (
                            <button
                              className="info-panel-remove-btn"
                              disabled={isMemberActionLoading}
                              onClick={() => handleRemoveMember(member.id)}
                              title="Remove member"
                            >
                              ✕
                            </button>
                          )}
                        </div>
                      );
                    })
                  )}
                  {Number(user?.id) === Number(groupAdminId) && (
                    <div className="px-3 pt-2 pb-1">
                      <button className="info-panel-add-btn" onClick={handleOpenAddMember}>
                        + Add Member
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div className="info-panel-section">
                <div className="info-panel-section-label">Settings</div>
                <div className="info-panel-setting-row" onClick={() => setIsSettingsOpen(true)}>
                  <span className="info-panel-setting-label">Security Settings</span>
                  <span className="info-panel-setting-chevron">›</span>
                </div>
                {activeGroup && (
                  <div className="info-panel-setting-row" onClick={handleLeaveGroup} style={{ cursor: 'pointer' }}>
                    <span className="info-panel-setting-label" style={{ color: '#fd7e14' }}>Leave Group</span>
                    <span className="info-panel-setting-chevron" style={{ color: '#fd7e14' }}>›</span>
                  </div>
                )}
                {activeGroup && Number(user?.id) === Number(groupAdminId) && (
                  <div className="info-panel-setting-row" onClick={handleDeleteGroup} style={{ cursor: 'pointer' }}>
                    <span className="info-panel-setting-label" style={{ color: '#dc3545' }}>Delete Group</span>
                    <span className="info-panel-setting-chevron" style={{ color: '#dc3545' }}>›</span>
                  </div>
                )}
              </div>

              {activeGroup && Number(user?.id) === Number(groupAdminId) && (
                <div className="px-3 pb-4">
                  <button
                    className="info-panel-delete-btn"
                    onClick={handleDeleteGroup}
                    disabled={isMemberActionLoading}
                  >
                    Delete Group
                  </button>
                </div>
              )}
            </div>
          </aside>
        )}
      </div>

      <Modal
        show={isSettingsOpen}
        onHide={() => setIsSettingsOpen(false)}
        centered
        size="lg"
      >
        <Modal.Header closeButton>
          <Modal.Title>Security Settings</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <Tabs defaultActiveKey="security" className="mb-3">
            <Tab eventKey="security" title="Security">
              <div className="settings-section">
                <div className="settings-row">
                  <div>
                    <div className="settings-label">MFA Status</div>
                    <div className="settings-subtext">Time-based one-time password</div>
                  </div>
                  <div className="d-flex align-items-center gap-2">
                    <Badge bg={user?.mfaEnabled ? 'success' : 'secondary'}>
                      {user?.mfaEnabled ? 'Enabled' : 'Not enabled'}
                    </Badge>
                    {!user?.mfaEnabled && (
                      <Button size="sm" variant="warning" onClick={onMFASetup}>
                        Setup MFA
                      </Button>
                    )}
                  </div>
                </div>
                <div className="settings-row">
                  <div>
                    <div className="settings-label">Passkey Status</div>
                    <div className="settings-subtext">Biometric or WebAuthn device</div>
                  </div>
                  <div className="d-flex align-items-center gap-2">
                    <Badge bg={user?.biometricEnabled ? 'success' : 'secondary'}>
                      {user?.biometricEnabled ? 'Linked' : 'Not linked'}
                    </Badge>
                    <Button size="sm" variant="warning" onClick={onBiometricSetup}>
                      {user?.biometricEnabled ? 'Re-register' : 'Register Passkey'}
                    </Button>
                  </div>
                </div>
              </div>

              <div className="settings-section">
                <div className="d-flex justify-content-between align-items-center">
                  <div className="settings-label">E2EE Keys</div>
                  <Button size="sm" variant="outline-secondary" onClick={() => setShowKeys((prev) => !prev)}>
                    {showKeys ? 'Hide' : 'Show'}
                  </Button>
                </div>
                <div className="settings-block">
                  <div className="settings-label">Public Key</div>
                  <div className="settings-code">{showKeys ? (securityKeys.publicKey || 'No public key stored.') : maskKey(securityKeys.publicKey)}</div>
                </div>
                <div className="settings-block">
                  <div className="settings-label">Private Key</div>
                  <div className="settings-code">{showKeys ? (securityKeys.privateKey || 'No private key stored.') : maskKey(securityKeys.privateKey)}</div>
                </div>
              </div>
            </Tab>
          </Tabs>
        </Modal.Body>
        <Modal.Footer className="justify-content-between">
          <div className="text-muted small">Security transparency enabled.</div>
          <Button variant="outline-danger" onClick={onLogout}>
            🚪 Logout
          </Button>
        </Modal.Footer>
      </Modal>

      <Modal
        show={isAddMemberOpen}
        onHide={() => setIsAddMemberOpen(false)}
        centered
      >
        <Modal.Header closeButton>
          <Modal.Title>Add Group Member</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <Form onSubmit={handleSearchGroupMembers}>
            <Form.Control
              type="text"
              placeholder="Search by name or email"
              value={memberSearchQuery}
              onChange={(event) => setMemberSearchQuery(event.target.value)}
            />
          </Form>
          {memberSearchError && <Alert variant="warning" className="mt-3">{memberSearchError}</Alert>}
          <div className="mt-3">
            {isMemberSearchLoading ? (
              <div className="text-muted">Searching...</div>
            ) : memberSearchResults.length === 0 ? (
              <div className="text-muted">No users found.</div>
            ) : (
              <ListGroup variant="flush">
                {memberSearchResults.map((member) => {
                  const displayName = `${member.firstName || ''} ${member.lastName || ''}`.trim() || member.email;
                  return (
                    <ListGroup.Item key={member.id} className="d-flex align-items-center justify-content-between">
                      <div>
                        <div style={{ fontWeight: 600 }}>{displayName}</div>
                        <div className="small text-muted">{member.email}</div>
                      </div>
                      <Button
                        size="sm"
                        variant="success"
                        disabled={isMemberActionLoading}
                        onClick={() => handleAddMember(member)}
                      >
                        Add
                      </Button>
                    </ListGroup.Item>
                  );
                })}
              </ListGroup>
            )}
          </div>
        </Modal.Body>
      </Modal>

      <Modal
        show={Boolean(selectedMemberProfile)}
        onHide={() => setSelectedMemberProfile(null)}
        centered
      >
        <Modal.Header closeButton>
          <Modal.Title>User Profile</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          {selectedMemberProfile && (
            <div>
              <div style={{ fontWeight: 600 }}>
                {`${selectedMemberProfile.firstName || ''} ${selectedMemberProfile.lastName || ''}`.trim() || selectedMemberProfile.email}
              </div>
              <div className="text-muted">{selectedMemberProfile.email}</div>
              <div className="text-muted" style={{ marginTop: 8 }}>
                Account ID: {selectedMemberProfile.id}
              </div>
              <div className="text-muted" style={{ marginTop: 8 }}>
                Joined: {formatJoinDate(selectedMemberProfile.joinedAt)}
              </div>
            </div>
          )}
        </Modal.Body>
      </Modal>

      <Modal
        show={isLightboxOpen}
        onHide={closeLightbox}
        centered
        fullscreen
        contentClassName="bg-transparent"
        backdropClassName="bg-dark"
      >
        <div
          className="d-flex justify-content-end p-3"
          style={{ position: 'absolute', top: 0, right: 0, width: '100%', zIndex: 3 }}
        >
          <Button variant="light" onClick={closeLightbox}>
            ✕
          </Button>
        </div>
        <div
          className="d-flex align-items-center justify-content-center"
          style={{ height: '100vh', width: '100vw' }}
          onClick={closeLightbox}
        >
          {selectedImage && (
            <img
              src={selectedImage}
              alt="Preview"
              style={{ maxWidth: '90vw', maxHeight: '90vh', objectFit: 'contain', borderRadius: 8 }}
              onClick={(event) => event.stopPropagation()}
            />
          )}
        </div>
      </Modal>

      <Modal
        show={isGroupModalOpen}
        onHide={() => setIsGroupModalOpen(false)}
        centered
        size="lg"
      >
        <Modal.Header closeButton>
          <Modal.Title>Create Group</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <Form>
            <Form.Group className="mb-3">
              <Form.Label>Group name</Form.Label>
              <Form.Control
                type="text"
                placeholder="Department updates"
                value={groupName}
                onChange={(event) => setGroupName(event.target.value)}
              />
            </Form.Group>
            <Form.Group className="mb-3">
              <Form.Label>Description</Form.Label>
              <Form.Control
                as="textarea"
                rows={3}
                placeholder="Optional summary of the group"
                value={groupDescription}
                onChange={(event) => setGroupDescription(event.target.value)}
              />
            </Form.Group>
            <div className="text-muted text-uppercase mb-2" style={{ fontSize: 11, letterSpacing: '0.08em' }}>
              Select members
            </div>
            {contacts.length === 0 ? (
              <div className="text-muted">Add contacts first to create a group.</div>
            ) : (
              <div style={{ maxHeight: 240, overflowY: 'auto' }}>
                {contacts.map((contact) => {
                  const displayName = `${contact.firstName || ''} ${contact.lastName || ''}`.trim() || contact.email;
                  const isChecked = selectedGroupMembers.has(Number(contact.id));
                  return (
                    <Form.Check
                      key={contact.id}
                      type="checkbox"
                      label={displayName}
                      checked={isChecked}
                      onChange={() => toggleGroupMember(Number(contact.id))}
                      className="mb-2"
                    />
                  );
                })}
              </div>
            )}
          </Form>
        </Modal.Body>
        <Modal.Footer>
          <Button variant="outline-secondary" onClick={() => setIsGroupModalOpen(false)}>
            Cancel
          </Button>
          <Button variant="primary" onClick={handleCreateGroup} disabled={isCreatingGroup}>
            {isCreatingGroup ? 'Creating...' : 'Create Group'}
          </Button>
        </Modal.Footer>
      </Modal>
    </Container>
  );
};

export default Dashboard;
