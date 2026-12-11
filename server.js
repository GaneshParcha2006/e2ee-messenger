const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const Database = require('better-sqlite3');
const webpush = require('web-push');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const DATA_DIR = process.env.DATA_DIR || __dirname;
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

// ==========================================
// 1. SQLITE DATABASE & VAPID KEYS
// ==========================================
const db = new Database(path.join(DATA_DIR, 'chat.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS app_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    public_key TEXT,
    avatar_url TEXT,
    last_seen TEXT
  );

  CREATE TABLE IF NOT EXISTS contacts (
    owner_username TEXT NOT NULL,
    contact_username TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (owner_username, contact_username)
  );

  CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    subscription_json TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL,
    username TEXT NOT NULL,
    encrypted_group_key TEXT NOT NULL,
    key_sender TEXT NOT NULL,
    PRIMARY KEY (group_id, username)
  );

  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    chat_type TEXT NOT NULL DEFAULT 'dm',
    sender TEXT NOT NULL,
    sender_display TEXT NOT NULL,
    recipient TEXT NOT NULL,
    ciphertext TEXT DEFAULT '',
    media_url TEXT,
    media_type TEXT,
    media_iv TEXT,
    view_once INTEGER DEFAULT 0,
    view_once_opened INTEGER DEFAULT 0,
    reactions TEXT DEFAULT '{}',
    deleted_for TEXT DEFAULT '[]',
    is_read INTEGER DEFAULT 0,
    edited_at INTEGER,
    deleted_at INTEGER,
    expires_at INTEGER,
    timestamp TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS pinned_messages (
    chat_key TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    pinned_by TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS statuses (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    display_name TEXT NOT NULL,
    text TEXT DEFAULT '',
    media_url TEXT,
    bg_color TEXT DEFAULT '#005c4b',
    viewers TEXT DEFAULT '[]',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_messages_lookup ON messages (chat_type, recipient, created_at);
  CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages (expires_at);
`);

// Auto-generate & persist VAPID keys for Web Push
let vapidRow = db.prepare(`SELECT value FROM app_config WHERE key = 'vapid_keys'`).get();
let vapidKeys;
if (vapidRow) {
  vapidKeys = JSON.parse(vapidRow.value);
} else {
  vapidKeys = webpush.generateVAPIDKeys();
  db.prepare(`INSERT INTO app_config (key, value) VALUES ('vapid_keys', ?)`).run(JSON.stringify(vapidKeys));
}
webpush.setVapidDetails('mailto:admin@e2ee-messenger.local', vapidKeys.publicKey, vapidKeys.privateKey);

function hashPin(usernameKey, pin) {
  return crypto.createHash('sha256').update(`${usernameKey}:${String(pin).trim()}`).digest('hex');
}

// Prepared Statements
const getUserStmt = db.prepare(`SELECT * FROM users WHERE username = ?`);
const createUserStmt = db.prepare(`INSERT INTO users (username, display_name, pin_hash, last_seen) VALUES (?, ?, ?, ?)`);
const updateLastSeenStmt = db.prepare(`UPDATE users SET last_seen = ? WHERE username = ?`);
const updatePublicKeyStmt = db.prepare(`UPDATE users SET public_key = ? WHERE username = ?`);
const updateAvatarStmt = db.prepare(`UPDATE users SET avatar_url = ? WHERE username = ?`);

// Private Contact Book Statements
const addContactStmt = db.prepare(`INSERT OR IGNORE INTO contacts (owner_username, contact_username, added_at) VALUES (?, ?, ?)`);
const removeContactStmt = db.prepare(`DELETE FROM contacts WHERE owner_username = ? AND contact_username = ?`);
const getUserContactsStmt = db.prepare(`
  SELECT u.username, u.display_name, u.public_key, u.avatar_url, u.last_seen
  FROM contacts c
  JOIN users u ON c.contact_username = u.username
  WHERE c.owner_username = ?
  ORDER BY u.display_name ASC
`);
const getReverseContactOwnersStmt = db.prepare(`SELECT owner_username FROM contacts WHERE contact_username = ?`);

const savePushSubStmt = db.prepare(`INSERT OR REPLACE INTO push_subscriptions (endpoint, username, subscription_json) VALUES (?, ?, ?)`);
const getPushSubsForUserStmt = db.prepare(`SELECT endpoint, subscription_json FROM push_subscriptions WHERE username = ?`);
const deletePushSubStmt = db.prepare(`DELETE FROM push_subscriptions WHERE endpoint = ?`);

const createGroupStmt = db.prepare(`INSERT INTO groups (id, name, created_by, created_at) VALUES (?, ?, ?, ?)`);
const getGroupStmt = db.prepare(`SELECT * FROM groups WHERE id = ?`);
const deleteGroupStmt = db.prepare(`DELETE FROM groups WHERE id = ?`);
const addGroupMemberStmt = db.prepare(`INSERT OR REPLACE INTO group_members (group_id, username, encrypted_group_key, key_sender) VALUES (?, ?, ?, ?)`);
const removeSingleGroupMemberStmt = db.prepare(`DELETE FROM group_members WHERE group_id = ? AND username = ?`);
const clearGroupMembersStmt = db.prepare(`DELETE FROM group_members WHERE group_id = ?`);
const getUserGroupsStmt = db.prepare(`
  SELECT g.id, g.name, g.created_by, gm.encrypted_group_key, gm.key_sender
  FROM groups g JOIN group_members gm ON g.id = gm.group_id
  WHERE gm.username = ? ORDER BY g.created_at DESC
`);
const getGroupMembersStmt = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`);

const insertMsgStmt = db.prepare(`
  INSERT INTO messages (id, chat_type, sender, sender_display, recipient, ciphertext, media_url, media_type, media_iv, view_once, reactions, deleted_for, is_read, expires_at, timestamp, created_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', '[]', 0, ?, ?, ?)
`);
const getDmHistoryStmt = db.prepare(`SELECT * FROM messages WHERE chat_type = 'dm' AND ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)) ORDER BY created_at ASC`);
const getGroupHistoryStmt = db.prepare(`SELECT * FROM messages WHERE chat_type = 'group' AND recipient = ? ORDER BY created_at ASC`);
const deleteGroupMessagesStmt = db.prepare(`DELETE FROM messages WHERE chat_type = 'group' AND recipient = ?`);
const getMsgByIdStmt = db.prepare(`SELECT * FROM messages WHERE id = ?`);
const updateReactionStmt = db.prepare(`UPDATE messages SET reactions = ? WHERE id = ?`);
const editMsgStmt = db.prepare(`UPDATE messages SET ciphertext = ?, edited_at = ? WHERE id = ? AND sender = ?`);
const deleteForEveryoneStmt = db.prepare(`UPDATE messages SET ciphertext = '', media_url = NULL, media_type = NULL, media_iv = NULL, deleted_at = ? WHERE id = ? AND sender = ?`);
const updateDeletedForStmt = db.prepare(`UPDATE messages SET deleted_for = ? WHERE id = ?`);
const markViewOnceOpenedStmt = db.prepare(`UPDATE messages SET view_once_opened = 1, media_url = NULL, media_iv = NULL WHERE id = ?`);
const markReadStmt = db.prepare(`UPDATE messages SET is_read = 1 WHERE id = ?`);
const markDmReadStmt = db.prepare(`UPDATE messages SET is_read = 1 WHERE chat_type = 'dm' AND sender = ? AND recipient = ? AND is_read = 0`);
const getUnreadDmCountsStmt = db.prepare(`SELECT sender, COUNT(*) as count FROM messages WHERE chat_type = 'dm' AND recipient = ? AND is_read = 0 AND deleted_at IS NULL GROUP BY sender`);

const setPinStmt = db.prepare(`INSERT INTO pinned_messages (chat_key, message_id, pinned_by) VALUES (?, ?, ?) ON CONFLICT(chat_key) DO UPDATE SET message_id = excluded.message_id, pinned_by = excluded.pinned_by`);
const clearPinStmt = db.prepare(`DELETE FROM pinned_messages WHERE chat_key = ?`);
const getPinStmt = db.prepare(`SELECT * FROM pinned_messages WHERE chat_key = ?`);

const insertStatusStmt = db.prepare(`INSERT INTO statuses (id, username, display_name, text, media_url, bg_color, viewers, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, '[]', ?, ?)`);
const getActiveStatusesStmt = db.prepare(`SELECT * FROM statuses WHERE expires_at > ? ORDER BY created_at ASC`);
const getStatusByIdStmt = db.prepare(`SELECT * FROM statuses WHERE id = ?`);
const updateStatusViewersStmt = db.prepare(`UPDATE statuses SET viewers = ? WHERE id = ?`);
const purgeExpiredStatusesStmt = db.prepare(`DELETE FROM statuses WHERE expires_at <= ?`);

const getExpiredMsgsStmt = db.prepare(`SELECT id, chat_type, sender, recipient, media_url FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?`);
const purgeExpiredMsgsStmt = db.prepare(`DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?`);

// ==========================================
// 2. ENCRYPTED UPLOADS, HEALTH CHECK, PUSH SW & PWA
// ==========================================
const uploadDir = path.join(DATA_DIR, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

function deleteUploadedFile(mediaUrl) {
  if (!mediaUrl || !mediaUrl.startsWith('/uploads/')) return;
  fs.unlink(path.join(uploadDir, path.basename(mediaUrl)), () => {});
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => cb(null, `${Date.now()}-${Math.round(Math.random() * 1e9)}.enc`)
});

const upload = multer({ storage, limits: { fileSize: 55 * 1024 * 1024 } });

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(uploadDir));

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok', uptime: Math.floor(process.uptime()) });
});

app.get('/manifest.json', (req, res) => {
  res.json({
    name: 'E2EE Private Messenger',
    short_name: 'Messenger',
    start_url: '/',
    display: 'standalone',
    background_color: '#111b21',
    theme_color: '#202c33',
    icons: [{
      src: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='22' fill='%2300a884'/><text x='50' y='67' font-size='54' text-anchor='middle' fill='%23111b21'>🔐</text></svg>",
      sizes: '192x192',
      type: 'image/svg+xml'
    }]
  });
});

app.get('/sw.js', (req, res) => {
  res.type('application/javascript').send(`
    self.addEventListener('install', () => self.skipWaiting());
    self.addEventListener('activate', (e) => e.waitUntil(clients.claim()));

    self.addEventListener('push', (event) => {
      let data = { title: 'E2EE Messenger', body: '🔐 New encrypted message' };
      try { if (event.data) data = event.data.json(); } catch (e) {}
      event.waitUntil(
        self.registration.showNotification(data.title, {
          body: data.body,
          tag: data.tag || 'e2ee-msg',
          renotify: true
        })
      );
    });

    self.addEventListener('notificationclick', (event) => {
      event.notification.close();
      event.waitUntil(
        clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
          for (const client of list) {
            if ('focus' in client) return client.focus();
          }
          if (clients.openWindow) return clients.openWindow('/');
        })
      );
    });
  `);
});

app.get('/vapid-public-key', (req, res) => {
  res.json({ publicKey: vapidKeys.publicKey });
});

app.post('/upload', upload.single('media'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  res.json({ mediaUrl: `/uploads/${req.file.filename}` });
});

async function sendWebPushToUser(targetUsername, title, body, tag = 'e2ee-msg') {
  const subs = getPushSubsForUserStmt.all(targetUsername);
  for (const row of subs) {
    try {
      await webpush.sendNotification(JSON.parse(row.subscription_json), JSON.stringify({ title, body, tag }));
    } catch (err) {
      if (err.statusCode === 404 || err.statusCode === 410) {
        deletePushSubStmt.run(row.endpoint);
      }
    }
  }
}

// ==========================================
// 3. REAL-TIME SOCKET RELAY (SCOPED CONTACTS)
// ==========================================
const onlineSockets = new Map();

function emitToUser(usernameKey, event, data) {
  const sockets = onlineSockets.get(usernameKey);
  if (sockets) sockets.forEach(sockId => io.to(sockId).emit(event, data));
}

// Sends ONLY the contacts explicitly added by `usernameKey`
function sendUserContacts(usernameKey) {
  const myContacts = getUserContactsStmt.all(usernameKey);
  const formatted = myContacts.map(u => ({
    username: u.username,
    displayName: u.display_name,
    publicKey: u.public_key ? JSON.parse(u.public_key) : null,
    avatarUrl: u.avatar_url,
    lastSeen: u.last_seen,
    online: onlineSockets.has(u.username) && onlineSockets.get(u.username).size > 0
  }));
  emitToUser(usernameKey, 'user_list', formatted);
}

// Notify only users who have `targetUserKey` in their contact list
function notifyContactWatchers(targetUserKey) {
  const watchers = getReverseContactOwnersStmt.all(targetUserKey);
  watchers.forEach(w => sendUserContacts(w.owner_username));
}

function sendStatusesToUser(usernameKey) {
  const now = Date.now();
  purgeExpiredStatusesStmt.run(now);
  const myContactSet = new Set(getUserContactsStmt.all(usernameKey).map(c => c.username));
  myContactSet.add(usernameKey);

  const rows = getActiveStatusesStmt.all(now)
    .filter(r => myContactSet.has(r.username))
    .map(r => ({
      id: r.id,
      username: r.username,
      displayName: r.display_name,
      text: r.text,
      mediaUrl: r.media_url,
      bgColor: r.bg_color,
      viewers: JSON.parse(r.viewers || '[]'),
      createdAt: r.created_at
    }));
  emitToUser(usernameKey, 'status_list', rows);
}

function broadcastStatusesScoped() {
  for (const onlineUser of onlineSockets.keys()) {
    sendStatusesToUser(onlineUser);
  }
}

function sendUserGroups(usernameKey) {
  const groups = getUserGroupsStmt.all(usernameKey).map(g => {
    const members = getGroupMembersStmt.all(g.id).map(m => m.username);
    return {
      id: g.id,
      name: g.name,
      createdBy: g.created_by,
      encryptedGroupKey: g.encrypted_group_key,
      keySender: g.key_sender,
      members
    };
  });
  emitToUser(usernameKey, 'group_list', groups);
}

function formatDbRow(row) {
  return {
    id: row.id,
    chatType: row.chat_type,
    from: row.sender,
    fromName: row.sender_display,
    to: row.recipient,
    ciphertext: row.ciphertext,
    mediaUrl: row.media_url,
    mediaType: row.media_type,
    mediaIv: row.media_iv,
    viewOnce: Boolean(row.view_once),
    viewOnceOpened: Boolean(row.view_once_opened),
    reactions: row.reactions ? JSON.parse(row.reactions) : {},
    read: Boolean(row.is_read),
    edited: Boolean(row.edited_at),
    deleted: Boolean(row.deleted_at),
    expiresAt: row.expires_at,
    timestamp: row.timestamp
  };
}

setInterval(() => {
  const now = Date.now();
  const expired = getExpiredMsgsStmt.all(now);
  if (expired.length > 0) {
    expired.forEach(msg => deleteUploadedFile(msg.media_url));
    purgeExpiredMsgsStmt.run(now);
    expired.forEach(msg => {
      if (msg.chat_type === 'group') {
        io.to(`group_${msg.recipient}`).emit('message_expired', { chatId: msg.recipient, messageId: msg.id });
      } else {
        emitToUser(msg.sender, 'message_expired', { chatId: msg.recipient, messageId: msg.id });
        emitToUser(msg.recipient, 'message_expired', { chatId: msg.sender, messageId: msg.id });
      }
    });
  }
}, 5000);

io.on('connection', (socket) => {
  let currentUserKey = null;
  let currentDisplayName = null;

  socket.on('auth', ({ username, pin }) => {
    const cleanDisplay = (username || '').trim();
    const cleanPin = (pin || '').trim();
    if (!cleanDisplay || !/^\d{4}$/.test(cleanPin)) {
      socket.emit('auth_error', 'Enter a name and a valid 4-digit numeric PIN.');
      return;
    }

    const userKey = cleanDisplay.toLowerCase();
    const submittedHash = hashPin(userKey, cleanPin);
    const existingUser = getUserStmt.get(userKey);

    if (existingUser) {
      if (existingUser.pin_hash !== submittedHash) {
        socket.emit('auth_error', 'Wrong PIN for this username!');
        return;
      }
      updateLastSeenStmt.run(new Date().toISOString(), userKey);
    } else {
      createUserStmt.run(userKey, cleanDisplay, submittedHash, new Date().toISOString());
    }

    currentDisplayName = existingUser ? existingUser.display_name : cleanDisplay;
    currentUserKey = userKey;

    if (!onlineSockets.has(currentUserKey)) onlineSockets.set(currentUserKey, new Set());
    onlineSockets.get(currentUserKey).add(socket.id);

    getUserGroupsStmt.all(currentUserKey).forEach(g => socket.join(`group_${g.id}`));

    socket.emit('auth_success', {
      username: currentUserKey,
      displayName: currentDisplayName,
      avatarUrl: existingUser ? existingUser.avatar_url : null
    });

    const unreadRows = getUnreadDmCountsStmt.all(currentUserKey);
    const unreadMap = {};
    unreadRows.forEach(r => { unreadMap[r.sender] = r.count; });
    socket.emit('unread_summary', unreadMap);

    sendUserGroups(currentUserKey);
    sendUserContacts(currentUserKey);
    notifyContactWatchers(currentUserKey);
    sendStatusesToUser(currentUserKey);
  });

  // Add a Friend by Exact Username
  socket.on('add_contact', (targetUsernameRaw) => {
    if (!currentUserKey || !targetUsernameRaw) return;
    const targetKey = targetUsernameRaw.trim().toLowerCase();
    if (!targetKey || targetKey === currentUserKey) {
      socket.emit('contact_error', 'You cannot add yourself.');
      return;
    }

    const targetUser = getUserStmt.get(targetKey);
    if (!targetUser) {
      socket.emit('contact_error', `User "${targetUsernameRaw.trim()}" does not exist yet.`);
      return;
    }

    addContactStmt.run(currentUserKey, targetKey, Date.now());
    sendUserContacts(currentUserKey);
    sendStatusesToUser(currentUserKey);
    socket.emit('contact_added', { username: targetKey, displayName: targetUser.display_name });
  });

  // Remove a Friend from Contact List
  socket.on('remove_contact', (targetUsernameRaw) => {
    if (!currentUserKey || !targetUsernameRaw) return;
    const targetKey = targetUsernameRaw.trim().toLowerCase();
    removeContactStmt.run(currentUserKey, targetKey);
    sendUserContacts(currentUserKey);
    sendStatusesToUser(currentUserKey);
  });

  socket.on('save_push_subscription', (sub) => {
    if (!currentUserKey || !sub || !sub.endpoint) return;
    savePushSubStmt.run(sub.endpoint, currentUserKey, JSON.stringify(sub));
  });

  socket.on('publish_public_key', (publicKeyJwk) => {
    if (!currentUserKey || !publicKeyJwk) return;
    updatePublicKeyStmt.run(JSON.stringify(publicKeyJwk), currentUserKey);
    notifyContactWatchers(currentUserKey);
  });

  socket.on('update_avatar', (avatarUrl) => {
    if (!currentUserKey || !avatarUrl) return;
    updateAvatarStmt.run(avatarUrl, currentUserKey);
    notifyContactWatchers(currentUserKey);
  });

  // Create Group
  socket.on('create_group', ({ name, memberKeys }) => {
    if (!currentUserKey || !name || !memberKeys || typeof memberKeys !== 'object') return;
    const cleanGroupName = name.trim();
    if (!cleanGroupName) return;

    const groupId = `grp_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    createGroupStmt.run(groupId, cleanGroupName, currentUserKey, Date.now());

    Object.entries(memberKeys).forEach(([memberKey, encryptedGroupKey]) => {
      const cleanMember = memberKey.toLowerCase();
      // Ensure group members are visible to each other
      if (cleanMember !== currentUserKey) {
        addContactStmt.run(cleanMember, currentUserKey, Date.now());
        sendUserContacts(cleanMember);
      }
      addGroupMemberStmt.run(groupId, cleanMember, encryptedGroupKey, currentUserKey);
      const sockets = onlineSockets.get(cleanMember);
      if (sockets) {
        sockets.forEach(sockId => {
          const s = io.sockets.sockets.get(sockId);
          if (s) s.join(`group_${groupId}`);
        });
      }
      sendUserGroups(cleanMember);
    });
  });

  // Update Group Members & Rotate Group AES Key (Admin Only)
  socket.on('update_group_members', ({ groupId, memberKeys }) => {
    if (!currentUserKey || !groupId || !memberKeys || typeof memberKeys !== 'object') return;
    const grp = getGroupStmt.get(groupId);
    if (!grp || grp.created_by !== currentUserKey) return;

    const previousMembers = getGroupMembersStmt.all(groupId).map(m => m.username);
    const nextMembers = Object.keys(memberKeys).map(m => m.toLowerCase());

    clearGroupMembersStmt.run(groupId);
    Object.entries(memberKeys).forEach(([memberKey, encryptedGroupKey]) => {
      const cleanMember = memberKey.toLowerCase();
      if (cleanMember !== currentUserKey) {
        addContactStmt.run(cleanMember, currentUserKey, Date.now());
        sendUserContacts(cleanMember);
      }
      addGroupMemberStmt.run(groupId, cleanMember, encryptedGroupKey, currentUserKey);
      const sockets = onlineSockets.get(cleanMember);
      if (sockets) {
        sockets.forEach(sockId => {
          const s = io.sockets.sockets.get(sockId);
          if (s) s.join(`group_${groupId}`);
        });
      }
      sendUserGroups(cleanMember);
    });

    previousMembers.forEach(oldMember => {
      if (!nextMembers.includes(oldMember)) {
        const sockets = onlineSockets.get(oldMember);
        if (sockets) {
          sockets.forEach(sockId => {
            const s = io.sockets.sockets.get(sockId);
            if (s) s.leave(`group_${groupId}`);
          });
        }
        sendUserGroups(oldMember);
      }
    });
  });

  // Delete Entire Group (Creator/Admin Only)
  socket.on('delete_group', (groupId) => {
    if (!currentUserKey || !groupId) return;
    const grp = getGroupStmt.get(groupId);
    if (!grp || grp.created_by !== currentUserKey) return;

    const members = getGroupMembersStmt.all(groupId).map(m => m.username);
    const groupMsgs = getGroupHistoryStmt.all(groupId);
    groupMsgs.forEach(m => deleteUploadedFile(m.media_url));

    deleteGroupMessagesStmt.run(groupId);
    clearPinStmt.run(`group:${groupId}`);
    clearGroupMembersStmt.run(groupId);
    deleteGroupStmt.run(groupId);

    members.forEach(memberKey => {
      const sockets = onlineSockets.get(memberKey);
      if (sockets) {
        sockets.forEach(sockId => {
          const s = io.sockets.sockets.get(sockId);
          if (s) s.leave(`group_${groupId}`);
        });
      }
      sendUserGroups(memberKey);
    });
  });

  // Leave Group (Any Member)
  socket.on('leave_group', (groupId) => {
    if (!currentUserKey || !groupId) return;
    removeSingleGroupMemberStmt.run(groupId, currentUserKey);
    const sockets = onlineSockets.get(currentUserKey);
    if (sockets) {
      sockets.forEach(sockId => {
        const s = io.sockets.sockets.get(sockId);
        if (s) s.leave(`group_${groupId}`);
      });
    }
    sendUserGroups(currentUserKey);
  });

  socket.on('load_history', ({ chatType, targetId }) => {
    if (!currentUserKey || !targetId) return;
    const cleanTarget = targetId.toLowerCase();

    if (chatType === 'group') {
      const isMember = getGroupMembersStmt.all(targetId).some(m => m.username === currentUserKey);
      if (!isMember) return;
      socket.join(`group_${targetId}`);
      const rows = getGroupHistoryStmt.all(targetId)
        .filter(r => !JSON.parse(r.deleted_for || '[]').includes(currentUserKey));
      const pinKey = `group:${targetId}`;
      const pinned = getPinStmt.get(pinKey) || null;
      socket.emit('chat_history', { chatKey: pinKey, messages: rows.map(formatDbRow), pinned });
    } else {
      const changes = markDmReadStmt.run(cleanTarget, currentUserKey).changes;
      if (changes > 0) emitToUser(cleanTarget, 'conversation_read_ack', { by: currentUserKey });

      const rows = getDmHistoryStmt.all(currentUserKey, cleanTarget, cleanTarget, currentUserKey)
        .filter(r => !JSON.parse(r.deleted_for || '[]').includes(currentUserKey));
      const pairKey = `dm:${[currentUserKey, cleanTarget].sort().join('_')}`;
      const pinned = getPinStmt.get(pairKey) || null;
      socket.emit('chat_history', { chatKey: `dm:${cleanTarget}`, messages: rows.map(formatDbRow), pinned });
    }
  });

  socket.on('send_message', ({ chatType, to, ciphertext, mediaUrl, mediaType, mediaIv, viewOnce, ttlSeconds, id }) => {
    if (!currentUserKey || !to) return;
    const type = chatType === 'group' ? 'group' : 'dm';
    const recipientId = type === 'group' ? to : to.toLowerCase();
    const timestamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const createdAt = Date.now();
    const expiresAt = ttlSeconds && Number(ttlSeconds) > 0 ? createdAt + Number(ttlSeconds) * 1000 : null;
    const isViewOnce = viewOnce && mediaUrl ? 1 : 0;

    insertMsgStmt.run(
      id, type, currentUserKey, currentDisplayName, recipientId,
      ciphertext || '', mediaUrl || null, mediaType || null, mediaIv || null,
      isViewOnce, expiresAt, timestamp, createdAt
    );

    const payload = {
      id, chatType: type, from: currentUserKey, fromName: currentDisplayName, to: recipientId,
      ciphertext: ciphertext || '', mediaUrl: mediaUrl || null, mediaType: mediaType || null,
      mediaIv: mediaIv || null, viewOnce: Boolean(isViewOnce), viewOnceOpened: false,
      reactions: {}, read: false, edited: false, deleted: false, expiresAt, timestamp
    };

    if (type === 'group') {
      io.to(`group_${recipientId}`).emit('receive_message', payload);
      const grp = getGroupStmt.get(recipientId);
      const members = getGroupMembersStmt.all(recipientId).map(m => m.username);
      members.forEach(m => {
        if (m !== currentUserKey) {
          sendWebPushToUser(m, grp ? grp.name : 'Group Chat', `🔐 ${currentDisplayName} sent an encrypted message`, `grp-${recipientId}`);
        }
      });
    } else {
      // Auto-add sender to recipient's contacts so incoming DMs are always decryptable & visible
      addContactStmt.run(recipientId, currentUserKey, createdAt);
      sendUserContacts(recipientId);

      emitToUser(recipientId, 'receive_message', payload);
      emitToUser(currentUserKey, 'receive_message', payload);
      sendWebPushToUser(recipientId, currentDisplayName, '🔐 New encrypted message', `dm-${currentUserKey}`);
    }
  });

  socket.on('open_view_once', ({ chatType, to, messageId }) => {
    if (!currentUserKey || !messageId) return;
    const row = getMsgByIdStmt.get(messageId);
    if (!row || !row.view_once || row.view_once_opened || row.sender === currentUserKey) return;

    deleteUploadedFile(row.media_url);
    markViewOnceOpenedStmt.run(messageId);

    const payload = { chatType, from: row.sender, to: row.recipient, messageId };
    if (chatType === 'group') io.to(`group_${row.recipient}`).emit('view_once_burned', payload);
    else {
      emitToUser(row.sender, 'view_once_burned', payload);
      emitToUser(row.recipient, 'view_once_burned', payload);
    }
  });

  socket.on('edit_message', ({ chatType, to, messageId, newCiphertext }) => {
    if (!currentUserKey || !messageId || !newCiphertext) return;
    const changes = editMsgStmt.run(newCiphertext, Date.now(), messageId, currentUserKey).changes;
    if (changes === 0) return;

    const payload = { chatType, from: currentUserKey, to, messageId, newCiphertext };
    if (chatType === 'group') io.to(`group_${to}`).emit('message_edited', payload);
    else {
      emitToUser(to.toLowerCase(), 'message_edited', payload);
      emitToUser(currentUserKey, 'message_edited', payload);
    }
  });

  socket.on('delete_message', ({ chatType, to, messageId, scope }) => {
    if (!currentUserKey || !messageId) return;
    const row = getMsgByIdStmt.get(messageId);
    if (!row) return;

    if (scope === 'everyone' && row.sender === currentUserKey) {
      deleteUploadedFile(row.media_url);
      deleteForEveryoneStmt.run(Date.now(), messageId, currentUserKey);

      const payload = { chatType, from: currentUserKey, to, messageId };
      if (chatType === 'group') io.to(`group_${to}`).emit('message_deleted_everyone', payload);
      else {
        emitToUser(to.toLowerCase(), 'message_deleted_everyone', payload);
        emitToUser(currentUserKey, 'message_deleted_everyone', payload);
      }
    } else {
      const deletedFor = JSON.parse(row.deleted_for || '[]');
      if (!deletedFor.includes(currentUserKey)) {
        deletedFor.push(currentUserKey);
        updateDeletedForStmt.run(JSON.stringify(deletedFor), messageId);
      }
      emitToUser(currentUserKey, 'message_deleted_me', { chatType, to, messageId });
    }
  });

  socket.on('pin_message', ({ chatType, to, messageId }) => {
    if (!currentUserKey || !to) return;
    const pairKey = chatType === 'group' ? `group:${to}` : `dm:${[currentUserKey, to.toLowerCase()].sort().join('_')}`;

    if (!messageId) {
      clearPinStmt.run(pairKey);
      const payload = { chatType, from: currentUserKey, to, pinned: null };
      if (chatType === 'group') io.to(`group_${to}`).emit('pin_updated', payload);
      else {
        emitToUser(to.toLowerCase(), 'pin_updated', payload);
        emitToUser(currentUserKey, 'pin_updated', payload);
      }
      return;
    }

    setPinStmt.run(pairKey, messageId, currentDisplayName);
    const pinned = getPinStmt.get(pairKey);
    const payload = { chatType, from: currentUserKey, to, pinned };

    if (chatType === 'group') io.to(`group_${to}`).emit('pin_updated', payload);
    else {
      emitToUser(to.toLowerCase(), 'pin_updated', payload);
      emitToUser(currentUserKey, 'pin_updated', payload);
    }
  });

  socket.on('toggle_reaction', ({ chatType, to, messageId, emoji }) => {
    if (!currentUserKey || !messageId) return;
    const row = getMsgByIdStmt.get(messageId);
    if (!row || row.deleted_at) return;

    const reactions = row.reactions ? JSON.parse(row.reactions) : {};
    if (reactions[currentUserKey] === emoji) delete reactions[currentUserKey];
    else reactions[currentUserKey] = emoji;
    updateReactionStmt.run(JSON.stringify(reactions), messageId);

    const payload = { chatType, from: currentUserKey, to, messageId, reactions };
    if (chatType === 'group') io.to(`group_${to}`).emit('reaction_updated', payload);
    else {
      emitToUser(to.toLowerCase(), 'reaction_updated', payload);
      emitToUser(currentUserKey, 'reaction_updated', payload);
    }
  });

  socket.on('post_status', ({ text, mediaUrl, bgColor }) => {
    if (!currentUserKey || (!text && !mediaUrl)) return;
    const now = Date.now();
    const id = `st_${now}_${Math.random().toString(36).slice(2, 6)}`;
    insertStatusStmt.run(id, currentUserKey, currentDisplayName, (text || '').trim(), mediaUrl || null, bgColor || '#005c4b', now, now + 86400000);
    broadcastStatusesScoped();
  });

  socket.on('view_status', (statusId) => {
    if (!currentUserKey || !statusId) return;
    const st = getStatusByIdStmt.get(statusId);
    if (!st || st.username === currentUserKey) return;
    const viewers = JSON.parse(st.viewers || '[]');
    if (!viewers.includes(currentDisplayName)) {
      viewers.push(currentDisplayName);
      updateStatusViewersStmt.run(JSON.stringify(viewers), statusId);
      broadcastStatusesScoped();
    }
  });

  socket.on('call_offer', ({ to, offer, callType }) => {
    if (!currentUserKey || !to) return;
    const target = to.toLowerCase();
    addContactStmt.run(target, currentUserKey, Date.now());
    sendUserContacts(target);
    emitToUser(target, 'incoming_call', { from: currentUserKey, fromName: currentDisplayName, offer, callType });
    sendWebPushToUser(target, `Incoming ${callType} call`, `${currentDisplayName} is calling you`, `call-${currentUserKey}`);
  });

  socket.on('call_answer', ({ to, answer }) => {
    if (!currentUserKey || !to) return;
    emitToUser(to.toLowerCase(), 'call_answered', { from: currentUserKey, answer });
  });

  socket.on('call_ice_candidate', ({ to, candidate }) => {
    if (!currentUserKey || !to) return;
    emitToUser(to.toLowerCase(), 'call_ice_candidate', { from: currentUserKey, candidate });
  });

  socket.on('call_end', ({ to, reason }) => {
    if (!currentUserKey || !to) return;
    emitToUser(to.toLowerCase(), 'call_ended', { from: currentUserKey, reason: reason || 'Call ended' });
  });

  socket.on('typing', ({ chatType, to, isTyping }) => {
    if (!currentUserKey || !to) return;
    if (chatType === 'group') socket.to(`group_${to}`).emit('user_typing', { chatKey: `group:${to}`, fromName: currentDisplayName, isTyping });
    else emitToUser(to.toLowerCase(), 'user_typing', { chatKey: `dm:${currentUserKey}`, fromName: currentDisplayName, isTyping });
  });

  socket.on('mark_read', ({ to, messageId }) => {
    if (!currentUserKey || !to || !messageId) return;
    markReadStmt.run(messageId);
    emitToUser(to.toLowerCase(), 'message_read_ack', { from: currentUserKey, messageId });
  });

  socket.on('disconnect', () => {
    if (currentUserKey && onlineSockets.has(currentUserKey)) {
      onlineSockets.get(currentUserKey).delete(socket.id);
      if (onlineSockets.get(currentUserKey).size === 0) {
        onlineSockets.delete(currentUserKey);
        updateLastSeenStmt.run(new Date().toISOString(), currentUserKey);
      }
      notifyContactWatchers(currentUserKey);
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Private-Contact E2EE Messenger running on port ${PORT}`);
});