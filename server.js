const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const webpush = require('web-push');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e7 });

app.use(express.json());

// ==========================================
// 1. PERSISTENT STORAGE & SQLITE DATABASE
// ==========================================
const DATA_DIR = process.env.DATA_DIR || __dirname;
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, 'messenger.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    pin_salt TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    avatar_url TEXT,
    public_key TEXT,
    last_seen TEXT
  );

  CREATE TABLE IF NOT EXISTS contacts (
    owner_username TEXT NOT NULL,
    contact_username TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (owner_username, contact_username)
  );

  CREATE TABLE IF NOT EXISTS push_subscriptions (
    username TEXT NOT NULL,
    endpoint TEXT PRIMARY KEY,
    subscription_json TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_by TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS group_members (
    group_id TEXT NOT NULL,
    username TEXT NOT NULL,
    encrypted_key TEXT,
    key_sender TEXT,
    PRIMARY KEY (group_id, username)
  );

  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    chat_key TEXT NOT NULL,
    chat_type TEXT NOT NULL,
    sender TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    recipient TEXT NOT NULL,
    ciphertext TEXT,
    media_url TEXT,
    media_type TEXT,
    media_iv TEXT,
    view_once INTEGER DEFAULT 0,
    view_once_opened INTEGER DEFAULT 0,
    reactions_json TEXT DEFAULT '{}',
    read_flag INTEGER DEFAULT 0,
    edited INTEGER DEFAULT 0,
    deleted INTEGER DEFAULT 0,
    hidden_for_json TEXT DEFAULT '[]',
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
    text TEXT,
    media_url TEXT,
    bg_color TEXT DEFAULT '#008069',
    viewers_json TEXT DEFAULT '[]',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS app_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

// ==========================================
// 2. VAPID KEYS FOR LOCK-SCREEN WEB PUSH
// ==========================================
let vapidPub = db.prepare(`SELECT value FROM app_config WHERE key = 'vapid_public'`).get();
let vapidPriv = db.prepare(`SELECT value FROM app_config WHERE key = 'vapid_private'`).get();

if (!vapidPub || !vapidPriv) {
  const keys = webpush.generateVAPIDKeys();
  db.prepare(`INSERT INTO app_config (key, value) VALUES ('vapid_public', ?)`).run(keys.publicKey);
  db.prepare(`INSERT INTO app_config (key, value) VALUES ('vapid_private', ?)`).run(keys.privateKey);
  vapidPub = { value: keys.publicKey };
  vapidPriv = { value: keys.privateKey };
}

webpush.setVapidDetails('mailto:admin@e2ee-messenger.local', vapidPub.value, vapidPriv.value);

app.get('/vapid-public-key', (req, res) => {
  res.json({ publicKey: vapidPub.value });
});

function sendPushToUser(username, payloadObj) {
  const subs = db.prepare(`SELECT endpoint, subscription_json FROM push_subscriptions WHERE username = ?`).all(username);
  const payloadStr = JSON.stringify(payloadObj);

  for (const row of subs) {
    try {
      const sub = JSON.parse(row.subscription_json);
      webpush.sendNotification(sub, payloadStr).catch((err) => {
        if (err.statusCode === 410 || err.statusCode === 404) {
          db.prepare(`DELETE FROM push_subscriptions WHERE endpoint = ?`).run(row.endpoint);
        }
      });
    } catch (e) {}
  }
}

// ==========================================
// 3. EXPRESS & ENCRYPTED BLOB UPLOAD CONFIG
// ==========================================
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UPLOADS_DIR));

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename: (req, file, cb) => {
    const unique = `${Date.now()}-${Math.round(Math.random() * 1e6)}`;
    const ext = path.extname(file.originalname) || '.bin';
    cb(null, `${unique}${ext}`);
  }
});
const upload = multer({ storage, limits: { fileSize: 25 * 1024 * 1024 } });

app.post('/upload', upload.single('media'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  res.json({ mediaUrl: `/uploads/${req.file.filename}` });
});

// ==========================================
// 4. HELPERS & ACCESS CONTROL
// ==========================================
const onlineSockets = new Map(); // usernameKey -> socket.id

function hashPin(pin, salt) {
  return crypto.scryptSync(pin, salt, 32).toString('hex');
}

function getDmChatKey(userA, userB) {
  return `dm:${[userA, userB].sort().join('_')}`;
}

function isUserOnline(usernameKey) {
  const sid = onlineSockets.get(usernameKey);
  return Boolean(sid && io.sockets.sockets.get(sid));
}

function sendContactsToUser(usernameKey) {
  const sid = onlineSockets.get(usernameKey);
  if (!sid) return;

  const rows = db.prepare(`
    SELECT u.username, u.display_name, u.avatar_url, u.public_key, u.last_seen
    FROM contacts c
    JOIN users u ON c.contact_username = u.username
    WHERE c.owner_username = ?
    ORDER BY u.display_name COLLATE NOCASE ASC
  `).all(usernameKey);

  const list = rows.map(u => ({
    username: u.username,
    displayName: u.display_name,
    avatarUrl: u.avatar_url,
    publicKey: u.public_key ? JSON.parse(u.public_key) : null,
    online: isUserOnline(u.username),
    lastSeen: u.last_seen
  }));

  io.to(sid).emit('user_list', list);
}

function broadcastPresenceUpdate(changedUsername) {
  sendContactsToUser(changedUsername);
  const watchers = db.prepare(`SELECT owner_username FROM contacts WHERE contact_username = ?`).all(changedUsername);
  watchers.forEach(w => sendContactsToUser(w.owner_username));
}

function getGroupsForUser(usernameKey) {
  const rows = db.prepare(`
    SELECT g.id, g.name, g.created_by, gm.encrypted_key, gm.key_sender
    FROM groups g
    JOIN group_members gm ON g.id = gm.group_id
    WHERE gm.username = ?
  `).all(usernameKey);

  return rows.map(g => {
    const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(g.id).map(r => r.username);
    return {
      id: g.id,
      name: g.name,
      createdBy: g.created_by,
      members,
      encryptedGroupKey: g.encrypted_key,
      keySender: g.key_sender
    };
  });
}

function sendGroupsToUser(usernameKey) {
  const sid = onlineSockets.get(usernameKey);
  if (sid) io.to(sid).emit('group_list', getGroupsForUser(usernameKey));
}

function broadcastStatuses() {
  const cutoff = new Date(Date.now() - 12 * 3600 * 1000).toISOString();
  const activeStatuses = db.prepare(`SELECT * FROM statuses WHERE created_at > ? ORDER BY created_at DESC`).all(cutoff);

  for (const [viewerKey, sid] of onlineSockets.entries()) {
    const allowedUsers = new Set([viewerKey]);
    db.prepare(`SELECT contact_username FROM contacts WHERE owner_username = ?`).all(viewerKey)
      .forEach(c => allowedUsers.add(c.contact_username));

    const visible = activeStatuses
      .filter(s => allowedUsers.has(s.username))
      .map(s => ({
        id: s.id,
        username: s.username,
        displayName: s.display_name,
        text: s.text,
        mediaUrl: s.media_url,
        bgColor: s.bg_color,
        viewers: JSON.parse(s.viewers_json),
        createdAt: s.created_at
      }));

    io.to(sid).emit('status_list', visible);
  }
}

function formatMessageRow(row) {
  return {
    id: row.id,
    chatType: row.chat_type,
    from: row.sender,
    fromName: row.sender_name,
    to: row.recipient,
    ciphertext: row.deleted ? '' : row.ciphertext,
    mediaUrl: row.deleted || row.view_once_opened ? null : row.media_url,
    mediaType: row.media_type,
    mediaIv: row.deleted || row.view_once_opened ? null : row.media_iv,
    viewOnce: Boolean(row.view_once),
    viewOnceOpened: Boolean(row.view_once_opened),
    reactions: JSON.parse(row.reactions_json || '{}'),
    read: Boolean(row.read_flag),
    edited: Boolean(row.edited),
    deleted: Boolean(row.deleted),
    expiresAt: row.expires_at,
    timestamp: row.timestamp
  };
}

function deleteLocalFile(mediaUrl) {
  if (!mediaUrl) return;
  const filePath = path.join(UPLOADS_DIR, path.basename(mediaUrl));
  fs.unlink(filePath, () => {});
}

// ==========================================
// 5. SOCKET.IO REAL-TIME ENGINE
// ==========================================
io.on('connection', (socket) => {

  socket.on('auth', ({ username, pin }) => {
    const cleanName = (username || '').trim();
    const cleanPin = (pin || '').trim();

    if (!cleanName || cleanName.length > 24) return socket.emit('auth_error', 'Enter a valid name (1–24 characters).');
    if (!/^\d{4}$/.test(cleanPin)) return socket.emit('auth_error', 'PIN must be exactly 4 digits.');

    const key = cleanName.toLowerCase();
    const existing = db.prepare(`SELECT * FROM users WHERE username = ?`).get(key);

    if (existing) {
      const checkHash = hashPin(cleanPin, existing.pin_salt);
      if (checkHash !== existing.pin_hash) {
        return socket.emit('auth_error', 'Wrong PIN for this name.');
      }
    } else {
      const salt = crypto.randomBytes(16).toString('hex');
      const pinHash = hashPin(cleanPin, salt);
      db.prepare(`INSERT INTO users (username, display_name, pin_salt, pin_hash, last_seen) VALUES (?, ?, ?, ?, ?)`)
        .run(key, cleanName, salt, pinHash, new Date().toISOString());
    }

    const userRow = db.prepare(`SELECT * FROM users WHERE username = ?`).get(key);

    const oldSocketId = onlineSockets.get(key);
    if (oldSocketId && oldSocketId !== socket.id) {
      const oldSock = io.sockets.sockets.get(oldSocketId);
      if (oldSock) oldSock.disconnect();
    }

    socket.usernameKey = key;
    socket.displayName = userRow.display_name;
    onlineSockets.set(key, socket.id);

    const unreadRows = db.prepare(`
      SELECT sender, COUNT(*) as cnt FROM messages
      WHERE chat_type = 'dm' AND recipient = ? AND read_flag = 0 AND deleted = 0
      GROUP BY sender
    `).all(key);
    const unreadMap = {};
    unreadRows.forEach(r => { unreadMap[r.sender] = r.cnt; });

    socket.emit('auth_success', {
      username: key,
      displayName: userRow.display_name,
      avatarUrl: userRow.avatar_url
    });
    socket.emit('unread_summary', unreadMap);

    sendContactsToUser(key);
    broadcastPresenceUpdate(key);
    sendGroupsToUser(key);
    broadcastStatuses();
  });

  // ==========================================
  // PRIVATE CONTACTS (ADD / REMOVE FRIEND)
  // ==========================================
  socket.on('add_contact', (targetInput) => {
    if (!socket.usernameKey) return;
    const targetKey = (targetInput || '').trim().toLowerCase();
    if (!targetKey) return;
    if (targetKey === socket.usernameKey) {
      return socket.emit('contact_error', 'You cannot add yourself as a contact.');
    }

    const targetUser = db.prepare(`SELECT username, display_name FROM users WHERE username = ?`).get(targetKey);
    if (!targetUser) {
      return socket.emit('contact_error', `No user found with exact username "${targetInput}". Ask your friend to register first.`);
    }

    db.prepare(`INSERT OR IGNORE INTO contacts (owner_username, contact_username, added_at) VALUES (?, ?, ?)`)
      .run(socket.usernameKey, targetKey, new Date().toISOString());

    sendContactsToUser(socket.usernameKey);
    broadcastStatuses();
    socket.emit('contact_added', { username: targetUser.username, displayName: targetUser.display_name });
  });

  socket.on('remove_contact', (targetUsername) => {
    if (!socket.usernameKey) return;
    const targetKey = (targetUsername || '').trim().toLowerCase();
    db.prepare(`DELETE FROM contacts WHERE owner_username = ? AND contact_username = ?`)
      .run(socket.usernameKey, targetKey);
    sendContactsToUser(socket.usernameKey);
    broadcastStatuses();
  });

  socket.on('save_push_subscription', (sub) => {
    if (!socket.usernameKey || !sub || !sub.endpoint) return;
    db.prepare(`INSERT OR REPLACE INTO push_subscriptions (username, endpoint, subscription_json) VALUES (?, ?, ?)`)
      .run(socket.usernameKey, sub.endpoint, JSON.stringify(sub));
  });

  socket.on('publish_public_key', (publicKeyJwk) => {
    if (!socket.usernameKey || !publicKeyJwk) return;
    db.prepare(`UPDATE users SET public_key = ? WHERE username = ?`).run(JSON.stringify(publicKeyJwk), socket.usernameKey);
    broadcastPresenceUpdate(socket.usernameKey);
  });

  socket.on('update_avatar', (avatarUrl) => {
    if (!socket.usernameKey) return;
    db.prepare(`UPDATE users SET avatar_url = ? WHERE username = ?`).run(avatarUrl, socket.usernameKey);
    broadcastPresenceUpdate(socket.usernameKey);
  });

  // ==========================================
  // GROUP CREATION, MEMBER MANAGEMENT & DELETION
  // ==========================================
  socket.on('create_group', ({ name, memberKeys }) => {
    if (!socket.usernameKey || !name || !memberKeys) return;
    const groupId = `grp_${Date.now()}`;
    db.prepare(`INSERT INTO groups (id, name, created_by) VALUES (?, ?, ?)`).run(groupId, name.trim(), socket.usernameKey);

    const insertMember = db.prepare(`INSERT INTO group_members (group_id, username, encrypted_key, key_sender) VALUES (?, ?, ?, ?)`);
    const allMembers = Object.keys(memberKeys);
    for (const memberUsername of allMembers) {
      insertMember.run(groupId, memberUsername, memberKeys[memberUsername], socket.usernameKey);
    }

    allMembers.forEach(m => sendGroupsToUser(m));
  });

  socket.on('update_group_members', ({ groupId, memberKeys }) => {
    if (!socket.usernameKey || !groupId || !memberKeys) return;
    const grp = db.prepare(`SELECT created_by FROM groups WHERE id = ?`).get(groupId);
    if (!grp || grp.created_by !== socket.usernameKey) return;

    const oldMembers = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(groupId).map(r => r.username);
    const newMembers = Object.keys(memberKeys);

    db.prepare(`DELETE FROM group_members WHERE group_id = ?`).run(groupId);
    const insertMember = db.prepare(`INSERT INTO group_members (group_id, username, encrypted_key, key_sender) VALUES (?, ?, ?, ?)`);
    for (const memberUsername of newMembers) {
      insertMember.run(groupId, memberUsername, memberKeys[memberUsername], socket.usernameKey);
    }

    const notifySet = new Set([...oldMembers, ...newMembers]);
    notifySet.forEach(u => sendGroupsToUser(u));
  });

  socket.on('leave_group', (groupId) => {
    if (!socket.usernameKey || !groupId) return;
    db.prepare(`DELETE FROM group_members WHERE group_id = ? AND username = ?`).run(groupId, socket.usernameKey);
    const remaining = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(groupId).map(r => r.username);

    if (remaining.length === 0) {
      const mediaRows = db.prepare(`SELECT media_url FROM messages WHERE chat_key = ?`).all(`group:${groupId}`);
      mediaRows.forEach(r => deleteLocalFile(r.media_url));
      db.prepare(`DELETE FROM messages WHERE chat_key = ?`).run(`group:${groupId}`);
      db.prepare(`DELETE FROM pinned_messages WHERE chat_key = ?`).run(`group:${groupId}`);
      db.prepare(`DELETE FROM groups WHERE id = ?`).run(groupId);
    } else {
      remaining.forEach(u => sendGroupsToUser(u));
    }
    sendGroupsToUser(socket.usernameKey);
  });

  socket.on('delete_group', (groupId) => {
    if (!socket.usernameKey || !groupId) return;
    const grp = db.prepare(`SELECT created_by FROM groups WHERE id = ?`).get(groupId);
    if (!grp || grp.created_by !== socket.usernameKey) return;

    const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(groupId).map(r => r.username);
    const mediaRows = db.prepare(`SELECT media_url FROM messages WHERE chat_key = ?`).all(`group:${groupId}`);
    mediaRows.forEach(r => deleteLocalFile(r.media_url));

    db.prepare(`DELETE FROM messages WHERE chat_key = ?`).run(`group:${groupId}`);
    db.prepare(`DELETE FROM pinned_messages WHERE chat_key = ?`).run(`group:${groupId}`);
    db.prepare(`DELETE FROM group_members WHERE group_id = ?`).run(groupId);
    db.prepare(`DELETE FROM groups WHERE id = ?`).run(groupId);

    members.forEach(u => sendGroupsToUser(u));
  });

  socket.on('load_history', ({ chatType, targetId }) => {
    if (!socket.usernameKey) return;
    const chatKey = chatType === 'group' ? `group:${targetId}` : getDmChatKey(socket.usernameKey, targetId.toLowerCase());
    const now = Date.now();

    const rows = db.prepare(`SELECT * FROM messages WHERE chat_key = ? ORDER BY created_at ASC`).all(chatKey);
    const visible = rows.filter(r => {
      if (r.expires_at && r.expires_at <= now) return false;
      const hidden = JSON.parse(r.hidden_for_json || '[]');
      return !hidden.includes(socket.usernameKey);
    }).map(formatMessageRow);

    if (chatType === 'dm') {
      const senderKey = targetId.toLowerCase();
      const updated = db.prepare(`
        UPDATE messages SET read_flag = 1
        WHERE chat_key = ? AND sender = ? AND recipient = ? AND read_flag = 0
      `).run(chatKey, senderKey, socket.usernameKey);

      if (updated.changes > 0) {
        const senderSocket = onlineSockets.get(senderKey);
        if (senderSocket) io.to(senderSocket).emit('conversation_read_ack', { by: socket.usernameKey });
      }
    }

    const pinRow = db.prepare(`SELECT * FROM pinned_messages WHERE chat_key = ?`).get(chatKey);
    socket.emit('chat_history', {
      chatKey: `${chatType}:${targetId}`,
      messages: visible,
      pinned: pinRow || null
    });
  });

  socket.on('send_message', ({ chatType, to, ciphertext, mediaUrl, mediaType, mediaIv, viewOnce, ttlSeconds, id }) => {
    if (!socket.usernameKey || (!ciphertext && !mediaUrl)) return;

    const msgId = id || `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const now = Date.now();
    const timestamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const ttl = Number(ttlSeconds) || 0;
    const expiresAt = ttl > 0 ? now + ttl * 1000 : null;
    const recipientKey = chatType === 'group' ? to : to.toLowerCase();
    const chatKey = chatType === 'group' ? `group:${recipientKey}` : getDmChatKey(socket.usernameKey, recipientKey);

    if (chatType === 'dm') {
      db.prepare(`INSERT OR IGNORE INTO contacts (owner_username, contact_username, added_at) VALUES (?, ?, ?)`)
        .run(recipientKey, socket.usernameKey, new Date().toISOString());
      sendContactsToUser(recipientKey);
    }

    db.prepare(`
      INSERT INTO messages (
        id, chat_key, chat_type, sender, sender_name, recipient,
        ciphertext, media_url, media_type, media_iv, view_once,
        expires_at, timestamp, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      msgId, chatKey, chatType, socket.usernameKey, socket.displayName, recipientKey,
      ciphertext || '', mediaUrl || null, mediaType || null, mediaIv || null, viewOnce ? 1 : 0,
      expiresAt, timestamp, now
    );

    const row = db.prepare(`SELECT * FROM messages WHERE id = ?`).get(msgId);
    const payload = formatMessageRow(row);

    if (chatType === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(recipientKey);
      const grp = db.prepare(`SELECT name FROM groups WHERE id = ?`).get(recipientKey);
      members.forEach(({ username }) => {
        const sid = onlineSockets.get(username);
        if (sid) io.to(sid).emit('receive_message', payload);
        if (username !== socket.usernameKey && !isUserOnline(username)) {
          sendPushToUser(username, {
            title: `${grp ? grp.name : 'Group'} (${socket.displayName})`,
            body: '🔐 New encrypted group message'
          });
        }
      });
    } else {
      const targetSocket = onlineSockets.get(recipientKey);
      if (targetSocket) io.to(targetSocket).emit('receive_message', payload);
      socket.emit('receive_message', payload);

      if (!isUserOnline(recipientKey)) {
        sendPushToUser(recipientKey, {
          title: socket.displayName,
          body: '🔐 New encrypted message'
        });
      }
    }
  });

  socket.on('open_view_once', ({ chatType, to, messageId }) => {
    if (!socket.usernameKey) return;
    const row = db.prepare(`SELECT * FROM messages WHERE id = ?`).get(messageId);
    if (!row || !row.view_once || row.view_once_opened) return;
    if (row.sender === socket.usernameKey) return;

    deleteLocalFile(row.media_url);
    db.prepare(`UPDATE messages SET view_once_opened = 1, media_url = NULL WHERE id = ?`).run(messageId);

    const payload = { chatType, from: row.sender, to: row.recipient, messageId };
    if (chatType === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(to);
      members.forEach(({ username }) => {
        const sid = onlineSockets.get(username);
        if (sid) io.to(sid).emit('view_once_burned', payload);
      });
    } else {
      const senderSid = onlineSockets.get(row.sender);
      if (senderSid) io.to(senderSid).emit('view_once_burned', payload);
      socket.emit('view_once_burned', payload);
    }
  });

  socket.on('edit_message', ({ chatType, to, messageId, newCiphertext }) => {
    if (!socket.usernameKey || !newCiphertext) return;
    const row = db.prepare(`SELECT * FROM messages WHERE id = ?`).get(messageId);
    if (!row || row.sender !== socket.usernameKey || row.deleted) return;

    db.prepare(`UPDATE messages SET ciphertext = ?, edited = 1 WHERE id = ?`).run(newCiphertext, messageId);
    const payload = { chatType, from: row.sender, to: row.recipient, messageId, newCiphertext };

    if (chatType === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(to);
      members.forEach(({ username }) => {
        const sid = onlineSockets.get(username);
        if (sid) io.to(sid).emit('message_edited', payload);
      });
    } else {
      const targetSid = onlineSockets.get(to.toLowerCase());
      if (targetSid) io.to(targetSid).emit('message_edited', payload);
      socket.emit('message_edited', payload);
    }
  });

  socket.on('delete_message', ({ chatType, to, messageId, scope }) => {
    if (!socket.usernameKey) return;
    const row = db.prepare(`SELECT * FROM messages WHERE id = ?`).get(messageId);
    if (!row) return;

    if (scope === 'everyone' && row.sender === socket.usernameKey) {
      deleteLocalFile(row.media_url);
      db.prepare(`UPDATE messages SET deleted = 1, ciphertext = '', media_url = NULL WHERE id = ?`).run(messageId);
      const payload = { chatType, from: row.sender, to: row.recipient, messageId };

      if (chatType === 'group') {
        const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(to);
        members.forEach(({ username }) => {
          const sid = onlineSockets.get(username);
          if (sid) io.to(sid).emit('message_deleted_everyone', payload);
        });
      } else {
        const targetSid = onlineSockets.get(to.toLowerCase());
        if (targetSid) io.to(targetSid).emit('message_deleted_everyone', payload);
        socket.emit('message_deleted_everyone', payload);
      }
    } else if (scope === 'me') {
      const hidden = JSON.parse(row.hidden_for_json || '[]');
      if (!hidden.includes(socket.usernameKey)) {
        hidden.push(socket.usernameKey);
        db.prepare(`UPDATE messages SET hidden_for_json = ? WHERE id = ?`).run(JSON.stringify(hidden), messageId);
      }
      socket.emit('message_deleted_me', { chatType, to, messageId });
    }
  });

  socket.on('pin_message', ({ chatType, to, messageId }) => {
    if (!socket.usernameKey) return;
    const chatKey = chatType === 'group' ? `group:${to}` : getDmChatKey(socket.usernameKey, to.toLowerCase());

    if (!messageId) {
      db.prepare(`DELETE FROM pinned_messages WHERE chat_key = ?`).run(chatKey);
    } else {
      db.prepare(`INSERT OR REPLACE INTO pinned_messages (chat_key, message_id, pinned_by) VALUES (?, ?, ?)`)
        .run(chatKey, messageId, socket.displayName);
    }

    const pinRow = db.prepare(`SELECT * FROM pinned_messages WHERE chat_key = ?`).get(chatKey) || null;
    const payload = { chatType, from: socket.usernameKey, to, pinned: pinRow };

    if (chatType === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(to);
      members.forEach(({ username }) => {
        const sid = onlineSockets.get(username);
        if (sid) io.to(sid).emit('pin_updated', payload);
      });
    } else {
      const targetSid = onlineSockets.get(to.toLowerCase());
      if (targetSid) io.to(targetSid).emit('pin_updated', payload);
      socket.emit('pin_updated', payload);
    }
  });

  socket.on('toggle_reaction', ({ chatType, to, messageId, emoji }) => {
    if (!socket.usernameKey) return;
    const row = db.prepare(`SELECT * FROM messages WHERE id = ?`).get(messageId);
    if (!row || row.deleted) return;

    const reactions = JSON.parse(row.reactions_json || '{}');
    if (reactions[socket.usernameKey] === emoji) delete reactions[socket.usernameKey];
    else reactions[socket.usernameKey] = emoji;

    db.prepare(`UPDATE messages SET reactions_json = ? WHERE id = ?`).run(JSON.stringify(reactions), messageId);
    const payload = { chatType, from: row.sender, to: row.recipient, messageId, reactions };

    if (chatType === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(to);
      members.forEach(({ username }) => {
        const sid = onlineSockets.get(username);
        if (sid) io.to(sid).emit('reaction_updated', payload);
      });
    } else {
      const targetSid = onlineSockets.get(to.toLowerCase());
      if (targetSid) io.to(targetSid).emit('reaction_updated', payload);
      socket.emit('reaction_updated', payload);
    }
  });

  socket.on('mark_read', ({ to, messageId }) => {
    if (!socket.usernameKey) return;
    db.prepare(`UPDATE messages SET read_flag = 1 WHERE id = ?`).run(messageId);
    const senderSid = onlineSockets.get(to.toLowerCase());
    if (senderSid) io.to(senderSid).emit('message_read_ack', { from: socket.usernameKey, messageId });
  });

  socket.on('typing', ({ chatType, to, isTyping }) => {
    if (!socket.usernameKey) return;
    if (chatType === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(to);
      members.forEach(({ username }) => {
        if (username !== socket.usernameKey) {
          const sid = onlineSockets.get(username);
          if (sid) io.to(sid).emit('user_typing', { chatKey: `group:${to}`, fromName: socket.displayName, isTyping });
        }
      });
    } else {
      const targetSid = onlineSockets.get(to.toLowerCase());
      if (targetSid) io.to(targetSid).emit('user_typing', { chatKey: `dm:${socket.usernameKey}`, fromName: socket.displayName, isTyping });
    }
  });

  // ==========================================
  // 24H -> 12H STATUS UPDATES
  // ==========================================
  socket.on('post_status', ({ text, mediaUrl, bgColor }) => {
    if (!socket.usernameKey || (!text && !mediaUrl)) return;
    const id = `st_${Date.now()}`;
    db.prepare(`INSERT INTO statuses (id, username, display_name, text, media_url, bg_color, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(id, socket.usernameKey, socket.displayName, text || '', mediaUrl || null, bgColor || '#008069', new Date().toISOString());
    broadcastStatuses();
  });

  socket.on('view_status', (statusId) => {
    if (!socket.usernameKey) return;
    const row = db.prepare(`SELECT * FROM statuses WHERE id = ?`).get(statusId);
    if (!row || row.username === socket.usernameKey) return;
    const viewers = JSON.parse(row.viewers_json || '[]');
    if (!viewers.includes(socket.displayName)) {
      viewers.push(socket.displayName);
      db.prepare(`UPDATE statuses SET viewers_json = ? WHERE id = ?`).run(JSON.stringify(viewers), statusId);
      broadcastStatuses();
    }
  });

  // ==========================================
  // WEBRTC CALLING SIGNALING + PUSH WAKEUP
  // ==========================================
  socket.on('call_offer', ({ to, offer, callType }) => {
    if (!socket.usernameKey) return;
    const recipientKey = to.toLowerCase();
    const targetSid = onlineSockets.get(recipientKey);

    if (targetSid) {
      io.to(targetSid).emit('incoming_call', { from: socket.usernameKey, fromName: socket.displayName, offer, callType });
    } else {
      sendPushToUser(recipientKey, {
        title: `📞 Incoming ${callType} call`,
        body: `${socket.displayName} is calling you! Open app to answer.`
      });
      socket.emit('call_ended', { reason: 'User is offline (sent wake-up alert)' });
    }
  });

  socket.on('call_answer', ({ to, answer }) => {
    if (!socket.usernameKey) return;
    const targetSid = onlineSockets.get(to.toLowerCase());
    if (targetSid) io.to(targetSid).emit('call_answered', { answer });
  });

  socket.on('call_ice_candidate', ({ to, candidate }) => {
    if (!socket.usernameKey) return;
    const targetSid = onlineSockets.get(to.toLowerCase());
    if (targetSid) io.to(targetSid).emit('call_ice_candidate', { candidate });
  });

  socket.on('call_end', ({ to, reason }) => {
    if (!socket.usernameKey) return;
    const targetSid = onlineSockets.get(to.toLowerCase());
    if (targetSid) io.to(targetSid).emit('call_ended', { reason: reason || 'Call ended' });
  });

  socket.on('disconnect', () => {
    if (socket.usernameKey && onlineSockets.get(socket.usernameKey) === socket.id) {
      onlineSockets.delete(socket.usernameKey);
      db.prepare(`UPDATE users SET last_seen = ? WHERE username = ?`).run(new Date().toISOString(), socket.usernameKey);
      broadcastPresenceUpdate(socket.usernameKey);
    }
  });
});

// ==========================================
// 6. BACKGROUND CLEANUP (TTL & 12H STATUSES)
// ==========================================
setInterval(() => {
  const now = Date.now();
  const expired = db.prepare(`SELECT * FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?`).all(now);

  for (const row of expired) {
    deleteLocalFile(row.media_url);
    db.prepare(`DELETE FROM messages WHERE id = ?`).run(row.id);

    if (row.chat_type === 'group') {
      const members = db.prepare(`SELECT username FROM group_members WHERE group_id = ?`).all(row.recipient);
      members.forEach(({ username }) => {
        const sid = onlineSockets.get(username);
        if (sid) io.to(sid).emit('message_expired', { chatId: row.recipient, messageId: row.id });
      });
    } else {
      const sSid = onlineSockets.get(row.sender);
      const rSid = onlineSockets.get(row.recipient);
      if (sSid) io.to(sSid).emit('message_expired', { chatId: row.recipient, messageId: row.id });
      if (rSid) io.to(rSid).emit('message_expired', { chatId: row.sender, messageId: row.id });
    }
  }

  const statusCutoff = new Date(Date.now() - 12 * 3600 * 1000).toISOString();
  const oldStatuses = db.prepare(`SELECT id FROM statuses WHERE created_at <= ?`).all(statusCutoff);
  if (oldStatuses.length > 0) {
    db.prepare(`DELETE FROM statuses WHERE created_at <= ?`).run(statusCutoff);
    broadcastStatuses();
  }
}, 5000);

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`E2EE Private Messenger running on http://localhost:${PORT}`);
});