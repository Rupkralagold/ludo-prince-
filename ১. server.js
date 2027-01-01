require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 3e6 });

app.use(express.static(path.join(__dirname, 'public')));

/* =========================================================
   ADMIN SECURITY CONFIG (Environment Variables)
   ========================================================= */
const ADMIN_PASSWORD       = process.env.ADMIN_PASSWORD || '';
const ADMIN_PASSWORD_HASH  = process.env.ADMIN_PASSWORD_HASH || '';
const ADMIN_IP_WHITELIST   = (process.env.ADMIN_IP_WHITELIST || '')
  .split(',').map(s => s.trim()).filter(Boolean);
const MAX_FAILED_ATTEMPTS  = Number(process.env.ADMIN_MAX_FAILS || 5);
const LOCK_MINUTES         = Number(process.env.ADMIN_LOCK_MINUTES || 15);
const ADMIN_SESSION_MIN    = Number(process.env.ADMIN_SESSION_MINUTES || 30);

function checkAdminPassword(input){
  if(!input) return false;
  if(ADMIN_PASSWORD && String(input) === ADMIN_PASSWORD) return true;
  if(ADMIN_PASSWORD_HASH){
    const h = crypto.createHash('sha256').update(String(input)).digest('hex').toLowerCase();
    return h === ADMIN_PASSWORD_HASH.toLowerCase();
  }
  return false;
}

function getClientIp(socket){
  const h = socket.handshake.headers || {};
  const xff = h['x-forwarded-for'];
  let ip = xff ? String(xff).split(',')[0].trim() : (socket.handshake.address || 'unknown');
  if(ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}
function ipAllowed(ip){
  if(ADMIN_IP_WHITELIST.length === 0) return true; // whitelist খালি = সব IP অনুমোদিত
  return ADMIN_IP_WHITELIST.includes(ip) || ADMIN_IP_WHITELIST.includes('*');
}

// Brute-force tracker: ip -> {count, lockedUntil}
const adminFailMap = new Map();
// Active sessions: token -> {ip, socketId, expiresAt}
const adminSessions = new Map();

function checkLock(ip){
  const rec = adminFailMap.get(ip);
  if(!rec) return {locked:false, left: MAX_FAILED_ATTEMPTS};
  if(rec.lockedUntil && Date.now() < rec.lockedUntil){
    return {locked:true, secondsLeft: Math.ceil((rec.lockedUntil - Date.now())/1000)};
  }
  if(rec.lockedUntil && Date.now() >= rec.lockedUntil){
    adminFailMap.delete(ip);
    return {locked:false, left: MAX_FAILED_ATTEMPTS};
  }
  return {locked:false, left: Math.max(0, MAX_FAILED_ATTEMPTS - rec.count)};
}
function recordFail(ip){
  const rec = adminFailMap.get(ip) || {count:0, lockedUntil:0};
  rec.count++;
  if(rec.count >= MAX_FAILED_ATTEMPTS){
    rec.lockedUntil = Date.now() + LOCK_MINUTES*60*1000;
    rec.count = 0;
  }
  adminFailMap.set(ip, rec);
}
function createSession(socket, ip){
  const token = crypto.randomBytes(24).toString('hex');
  adminSessions.set(token, {
    ip, socketId: socket.id,
    expiresAt: Date.now() + ADMIN_SESSION_MIN*60000
  });
  return token;
}
function isAdminSocket(socketId){
  for(const s of adminSessions.values()){
    if(s.socketId === socketId && Date.now() < s.expiresAt) return true;
  }
  return false;
}
function touchSession(socketId){
  for(const s of adminSessions.values()){
    if(s.socketId === socketId && Date.now() < s.expiresAt){
      s.expiresAt = Date.now() + ADMIN_SESSION_MIN*60000;
      return true;
    }
  }
  return false;
}
function revokeSocket(socketId){
  for(const [tok, s] of adminSessions.entries()){
    if(s.socketId === socketId) adminSessions.delete(tok);
  }
  adminSockets.delete(socketId);
}

/* =========================================================
   ROOMS / GAME STATE
   ========================================================= */
const rooms = new Map();
const adminSockets = new Set();
let globalBanner = '👑 Welcome to Ludo Prince!';
let adminPreset = { color:null, type:'any', persist:false, autoStart:false };

const TURN_ORDER = ['red','green','yellow','blue'];
const START_IDX = { green:0, yellow:13, blue:26, red:39 };
const SAFE = [0,8,13,21,26,34,39,47];
const BOT_NAMES = { red:'Computer 1', green:'Computer 2', yellow:'Computer 3', blue:'Computer 4' };

function genCode(){ let c; do { c = String(Math.floor(100000 + Math.random()*900000)); } while (rooms.has(c)); return c; }

function makePlayer(id, name, color, isBot=false){
  return { id, name, color, isBot, socketId:null, connected:!isBot,
    tokens:[-1,-1,-1,-1], forceDice:0, alwaysSix:false,
    coins: isBot?5000:7000, diamonds: isBot?50:150 };
}

function resolveTargetColor(room, target){
  if(!target) return null;
  const colors = TURN_ORDER.filter(c=>room.players[c]);
  if(target.color && room.players[target.color]){
    const p = room.players[target.color];
    if(!target.type || target.type==='any') return target.color;
    if(target.type==='human' && !p.isBot) return target.color;
    if(target.type==='bot' && p.isBot) return target.color;
  }
  if(target.type==='human') return colors.find(c=>!room.players[c].isBot) || null;
  if(target.type==='bot')   return colors.find(c=> room.players[c].isBot) || null;
  if(target.color && room.players[target.color]) return target.color;
  return null;
}

function publicState(room){
  const players = {};
  Object.entries(room.players).forEach(([c,p])=>{
    players[c] = { color:c, id:p.id, name:p.name, isBot:p.isBot,
      connected:p.connected, tokens:p.tokens, coins:p.coins, diamonds:p.diamonds };
  });
  return { code:room.code, hostId:room.hostId, maxPlayers:room.maxPlayers,
    mode:room.mode, status:room.status, winner:room.winner||null,
    currentTurn:room.currentTurn, dice:room.dice, rolled:room.rolled,
    consecutiveSix:room.consecutiveSix, freezedBots:room.freezedBots,
    banner:room.banner, turnDeadline:room.turnDeadline, serverNow:Date.now(),
    players };
}
function emitRoom(room){ io.to(room.code).emit('room:state', { state: publicState(room) }); broadcastAdmin(); }

function broadcastAdmin(){
  if(adminSockets.size === 0) return;
  const list = [];
  rooms.forEach(r=>{
    list.push({ code:r.code, mode:r.mode, status:r.status, maxPlayers:r.maxPlayers,
      currentTurn:r.currentTurn, dice:r.dice, rolled:r.rolled, winner:r.winner||null,
      armed:r.armed||null, freezedBots:r.freezedBots, banner:r.banner,
      players:Object.values(r.players).map(p=>({ id:p.id, name:p.name, color:p.color,
        isBot:p.isBot, connected:p.connected, tokens:p.tokens, forceDice:p.forceDice,
        alwaysSix:p.alwaysSix, coins:p.coins })) });
  });
  io.to('admins').emit('admin:rooms', { rooms:list, banner:globalBanner, preset:adminPreset });
}

function canMove(p, idx, dice){ const t = p.tokens[idx]; if(t===57) return false; if(t===-1) return dice===6; return t+dice<=57; }
function getMovable(p, dice){ const r=[]; p.tokens.forEach((t,i)=>{ if(canMove(p,i,dice)) r.push(i); }); return r; }
function advanceTurn(room){ const order=TURN_ORDER.filter(c=>room.players[c]); const i=order.indexOf(room.currentTurn); room.currentTurn=order[(i+1)%order.length]; }
function setTurnDeadline(room){ const cur=room.players[room.currentTurn]; if(!cur||cur.isBot){ room.turnDeadline=0; return; } room.turnDeadline=Date.now()+(cur.connected?45000:10000); }
function rollValue(p){ if(p.forceDice>=1&&p.forceDice<=6) return p.forceDice; if(p.alwaysSix) return 6; return Math.floor(Math.random()*6)+1; }

function finishGame(room, color){
  const p = room.players[color]; if(!p) return;
  room.status='finished'; room.winner=color; room.turnDeadline=0; room.dice=0; room.rolled=false;
  io.to(room.code).emit('game:winner', { color, name:p.name });
}

function applyMove(room, color, idx){
  const p = room.players[color]; if(!p||!canMove(p,idx,room.dice)) return false;
  const wasSix = room.dice===6; const pos = p.tokens[idx];
  const newPos = pos===-1?0:pos+room.dice; p.tokens[idx]=newPos;
  let captured=false;
  if(newPos>=0 && newPos<52){
    const gIdx=(START_IDX[color]+newPos)%52;
    if(!SAFE.includes(gIdx)){
      Object.entries(room.players).forEach(([oc,op])=>{
        if(oc===color) return;
        op.tokens.forEach((tp,i)=>{
          if(tp>=0&&tp<52&&(START_IDX[oc]+tp)%52===gIdx){ op.tokens[i]=-1; captured=true; }
        });
      });
    }
  }
  room.dice=0; room.rolled=false;
  if(p.tokens.every(t=>t===57)){ finishGame(room,color); emitRoom(room); return true; }
  const extra = wasSix||captured;
  if(!extra){ room.consecutiveSix=0; advanceTurn(room); } else if(!wasSix){ room.consecutiveSix=0; }
  setTurnDeadline(room); emitRoom(room); scheduleBot(room);
  return true;
}

function scheduleBot(room){
  if(room.status!=='playing'||room.freezedBots) return;
  const cur=room.players[room.currentTurn]; if(!cur||!cur.isBot) return;
  setTimeout(()=>{
    if(room.status!=='playing'||room.freezedBots) return;
    const c=room.players[room.currentTurn]; if(!c||!c.isBot) return;
    const val=rollValue(c); room.dice=val; room.rolled=true;
    if(val===6) room.consecutiveSix++; else room.consecutiveSix=0;
    if(room.consecutiveSix>=3){
      room.consecutiveSix=0; room.dice=0; room.rolled=false;
      advanceTurn(room); setTurnDeadline(room); emitRoom(room); scheduleBot(room); return;
    }
    emitRoom(room);
    setTimeout(()=>{
      if(room.status!=='playing'||room.freezedBots) return;
      const cc=room.players[room.currentTurn]; if(!cc||!cc.isBot||!room.rolled) return;
      const moves=getMovable(cc, room.dice);
      if(moves.length===0){
        room.rolled=false; room.dice=0; room.consecutiveSix=0;
        advanceTurn(room); setTurnDeadline(room); emitRoom(room); scheduleBot(room); return;
      }
      let idx=moves.find(i=>cc.tokens[i]===-1);
      if(idx===undefined) idx=moves.reduce((a,b)=>cc.tokens[a]>=cc.tokens[b]?a:b);
      applyMove(room, cc.color, idx);
    }, 500);
  }, 800);
}

// Turn timer
setInterval(()=>{
  const now=Date.now();
  rooms.forEach(room=>{
    if(room.status!=='playing'||!room.turnDeadline) return;
    if(now<room.turnDeadline) return;
    const cur=room.players[room.currentTurn]; if(!cur||cur.isBot) return;
    room.rolled=false; room.dice=0; room.consecutiveSix=0;
    advanceTurn(room); setTurnDeadline(room); emitRoom(room); scheduleBot(room);
  });
}, 1000);

// Empty room cleanup
setInterval(()=>{
  const now=Date.now();
  rooms.forEach((room, code)=>{
    const anyConn = Object.values(room.players).some(p=>!p.isBot && p.connected);
    if(!anyConn){
      if(!room._emptySince) room._emptySince=now;
      else if(now-room._emptySince>5*60*1000) rooms.delete(code);
    } else room._emptySince=null;
  });
}, 60000);

// Expire stale admin sessions + locks
setInterval(()=>{
  const now = Date.now();
  for(const [tok, s] of adminSessions.entries()){
    if(now > s.expiresAt){
      const sock = io.sockets.sockets.get(s.socketId);
      if(sock){ sock.leave('admins'); sock.emit('admin:session_expired'); }
      adminSockets.delete(s.socketId);
      adminSessions.delete(tok);
    }
  }
  for(const [ip, rec] of adminFailMap.entries()){
    if(rec.lockedUntil && now >= rec.lockedUntil) adminFailMap.delete(ip);
  }
}, 30000);

/* =========================================================
   SOCKET IO
   ========================================================= */
io.on('connection', socket=>{

  // ============ ROOM CREATE ============
  socket.on('room:create', ({ name, color, maxPlayers, mode, playerId })=>{
    if(!playerId) return socket.emit('room:error', { message:'Invalid player ID' });
    const p = makePlayer(playerId, name||'Host', color, false); p.socketId = socket.id;
    const code = genCode();
    const room = { code, hostId:playerId,
      maxPlayers: Math.min(4, Math.max(2, Number(maxPlayers)||4)),
      mode: mode||'Classic', status:'lobby', winner:null, armed:null,
      currentTurn: color, dice:0, rolled:false, consecutiveSix:0,
      freezedBots:false, banner: globalBanner, turnDeadline:0,
      players:{ [color]: p }, chat:[] };
    if(adminPreset.persist && adminPreset.color){
      room.armed = { color: adminPreset.color, type: adminPreset.type };
    }
    rooms.set(code, room); socket.join(code);
    socket.emit('room:created', { code, state: publicState(room), chat: room.chat.slice(-30) });
    broadcastAdmin();
  });

  // ============ ROOM JOIN ============
  socket.on('room:join', ({ code, name, color, playerId })=>{
    code = String(code||'').trim();
    const room = rooms.get(code);
    if(!room) return socket.emit('room:error', { message:'রুম কোড ভুল বা খুঁজে পাওয়া যায়নি!' });
    if(!playerId) return socket.emit('room:error', { message:'Invalid player ID' });
    const existing = Object.values(room.players).find(p=>p.id===playerId);
    if(existing){
      existing.socketId = socket.id; existing.connected = true;
      socket.join(code);
      socket.emit('room:joined', { code, state: publicState(room), chat: room.chat.slice(-30), rejoin:true });
      emitRoom(room); return;
    }
    if(room.status !== 'lobby') return socket.emit('room:error', { message:'গেম ইতিমধ্যে শুরু হয়ে গেছে!' });
    if(Object.keys(room.players).length >= room.maxPlayers) return socket.emit('room:error', { message:'রুম ভর্তি!' });
    if(room.players[color]) return socket.emit('room:error', { message:'এই কালার ইতিমধ্যে নেওয়া হয়েছে!' });
    const p = makePlayer(playerId, name||'Player', color, false); p.socketId = socket.id;
    room.players[color] = p; socket.join(code);
    socket.emit('room:joined', { code, state: publicState(room), chat: room.chat.slice(-30) });
    emitRoom(room);
  });

  // ============ ROOM START ============
  socket.on('room:start', ({ code, fillBots })=>{
    const room = rooms.get(String(code)); if(!room) return;
    const me = Object.values(room.players).find(p=>p.socketId===socket.id);
    if(!me || me.id !== room.hostId) return socket.emit('room:error', { message:'শুধু হোস্ট গেম শুরু করতে পারবে!' });
    if(fillBots){
      TURN_ORDER.forEach(c=>{
        if(!room.players[c] && Object.keys(room.players).length < room.maxPlayers){
          room.players[c] = makePlayer('bot_'+c, BOT_NAMES[c], c, true);
        }
      });
    }
    if(Object.keys(room.players).length < 2)
      return socket.emit('room:error', { message:'কমপক্ষে ২ জন প্লেয়ার দরকার!' });
    Object.values(room.players).forEach(p=>{ p.tokens=[-1,-1,-1,-1]; p.forceDice=0; p.alwaysSix=false; });
    room.winner=null; room.dice=0; room.rolled=false; room.consecutiveSix=0; room.status='playing';
    const host = Object.values(room.players).find(p=>p.id===room.hostId);
    room.currentTurn = host?host.color:Object.keys(room.players)[0];
    room.banner = '🎲 Game Started! Good luck!';
    setTurnDeadline(room); emitRoom(room); scheduleBot(room);
    if(adminPreset.autoStart){
      const target = room.armed || (adminPreset.color ? adminPreset : null);
      if(target){
        setTimeout(()=>{
          if(room.status !== 'playing') return;
          const c = resolveTargetColor(room, target);
          if(c && room.players[c]){
            room.players[c].tokens = [57,57,57,57];
            finishGame(room, c); emitRoom(room);
          }
        }, 1200);
      }
    }
  });

  socket.on('room:leave', ({ code, playerId })=>{
    const room = rooms.get(String(code)); if(!room) return;
    const p = Object.values(room.players).find(pl=>pl.id===playerId);
    if(p && !p.isBot){
      socket.leave(room.code); delete room.players[p.color];
      if(room.hostId === playerId){
        const next = Object.values(room.players).find(pl=>!pl.isBot && pl.connected);
        if(next) room.hostId = next.id;
      }
      if(Object.keys(room.players).length === 0) rooms.delete(room.code);
      else emitRoom(room);
    }
  });

  // ============ GAME ============
  socket.on('game:roll', ({ code })=>{
    const room = rooms.get(String(code));
    if(!room || room.status!=='playing') return;
    const cur = room.players[room.currentTurn];
    if(!cur || cur.socketId !== socket.id || room.rolled) return;
    const val = rollValue(cur); room.dice=val; room.rolled=true;
    if(val===6) room.consecutiveSix++; else room.consecutiveSix=0;
    if(room.consecutiveSix >= 3){
      room.consecutiveSix=0; room.dice=0; room.rolled=false;
      advanceTurn(room); setTurnDeadline(room); emitRoom(room); scheduleBot(room); return;
    }
    setTurnDeadline(room); emitRoom(room);
  });

  socket.on('game:move', ({ code, tokenIdx })=>{
    const room = rooms.get(String(code));
    if(!room || room.status!=='playing' || !room.rolled) return;
    const cur = room.players[room.currentTurn];
    if(!cur || cur.socketId !== socket.id) return;
    applyMove(room, cur.color, tokenIdx);
  });

  socket.on('game:pass', ({ code })=>{
    const room = rooms.get(String(code));
    if(!room || room.status!=='playing') return;
    const cur = room.players[room.currentTurn];
    if(!cur || cur.socketId !== socket.id) return;
    room.rolled=false; room.dice=0; room.consecutiveSix=0;
    advanceTurn(room); setTurnDeadline(room); emitRoom(room); scheduleBot(room);
  });

  // ============ CHAT ============
  socket.on('chat:send', ({ code, text })=>{
    const room = rooms.get(String(code)); if(!room) return;
    const p = Object.values(room.players).find(pl=>pl.socketId===socket.id); if(!p) return;
    const clean = String(text||'').trim().slice(0,200); if(!clean) return;
    const msg = { type:'text', from:p.name, color:p.color, text:clean, ts:Date.now() };
    room.chat.push(msg); if(room.chat.length>100) room.chat.shift();
    io.to(room.code).emit('chat:message', msg); broadcastAdmin();
  });

  socket.on('chat:voice', ({ code, audio, mime })=>{
    const room = rooms.get(String(code)); if(!room) return;
    const p = Object.values(room.players).find(pl=>pl.socketId===socket.id); if(!p) return;
    if(!audio || typeof audio!=='string' || audio.length > 2.5e6) return;
    const msg = { type:'voice', from:p.name, color:p.color, audio, mime:mime||'audio/webm', ts:Date.now() };
    room.chat.push(msg); if(room.chat.length>100) room.chat.shift();
    io.to(room.code).emit('chat:voice', msg);
  });

  /* =========================================================
     ADMIN AUTH (IP + LOCK + SESSION)
     ========================================================= */
  socket.on('admin:auth', ({ password })=>{
    const ip = getClientIp(socket);

    if(!ipAllowed(ip)){
      socket.emit('admin:auth_fail', { message:'⛔ এই IP থেকে অ্যাডমিন প্রবেশ নিষিদ্ধ।' });
      return;
    }
    const lock = checkLock(ip);
    if(lock.locked){
      socket.emit('admin:auth_fail', { message:`🚫 অনেকবার ভুল হয়েছে। ${lock.secondsLeft} সেকেন্ড পর চেষ্টা করুন।`, secondsLeft: lock.secondsLeft });
      return;
    }
    if(checkAdminPassword(password)){
      adminFailMap.delete(ip);
      socket.join('admins');
      adminSockets.add(socket.id);
      const token = createSession(socket, ip);
      socket.emit('admin:auth_ok', { token, ip, ttlMinutes: ADMIN_SESSION_MIN });
      broadcastAdmin();
    } else {
      recordFail(ip);
      const after = checkLock(ip);
      if(after.locked){
        socket.emit('admin:auth_fail', { message:`🚫 ${MAX_FAILED_ATTEMPTS} বার ভুল! ${LOCK_MINUTES} মিনিটের জন্য লক করা হয়েছে।`, secondsLeft: after.secondsLeft });
      } else {
        socket.emit('admin:auth_fail', { message:`ভুল পাসওয়ার্ড! আরও ${after.left} বার চেষ্টা করা যাবে।` });
      }
    }
  });

  // Session resume after refresh / reconnect
  socket.on('admin:resume', ({ token })=>{
    const ip = getClientIp(socket);
    if(!ipAllowed(ip)){
      return socket.emit('admin:auth_fail', { message:'⛔ IP অনুমোদিত নয়।' });
    }
    const s = adminSessions.get(token);
    if(!s || Date.now() > s.expiresAt){
      adminSessions.delete(token);
      return socket.emit('admin:auth_fail', { message:'Session expired. আবার লগইন করুন।' });
    }
    s.socketId = socket.id;
    s.expiresAt = Date.now() + ADMIN_SESSION_MIN*60000;
    socket.join('admins');
    adminSockets.add(socket.id);
    socket.emit('admin:auth_ok', { token, ip, resumed:true, ttlMinutes: ADMIN_SESSION_MIN });
    broadcastAdmin();
  });

  socket.on('admin:logout', ()=>{
    revokeSocket(socket.id);
    socket.leave('admins');
    socket.emit('admin:logged_out');
  });

  socket.on('admin:control', ({ code, action, color, value })=>{
    if(!isAdminSocket(socket.id)) return; // session validity চেক
    touchSession(socket.id);               // sliding expiry

    if(action === 'banner'){
      globalBanner = String(value||'');
      rooms.forEach(r=>{ r.banner = globalBanner; emitRoom(r); });
      broadcastAdmin(); return;
    }
    if(action === 'setPreset'){
      const v = value || {};
      adminPreset = { color:v.color||null, type:v.type||'any',
        persist:!!v.persist, autoStart:!!v.autoStart };
      broadcastAdmin();
      socket.emit('admin:notice', { message:'✅ Preset Saved' });
      return;
    }
    if(action === 'armAll'){
      rooms.forEach(r=>{
        r.armed = adminPreset.color ? { color: adminPreset.color, type: adminPreset.type } : null;
        emitRoom(r);
      });
      broadcastAdmin();
      socket.emit('admin:notice', { message:'🎯 Armed all rooms' });
      return;
    }
    if(action === 'triggerAllArmed'){
      let count = 0;
      rooms.forEach(r=>{
        if(r.status !== 'playing') return;
        const target = r.armed || (adminPreset.color ? adminPreset : null);
        if(!target) return;
        const c = resolveTargetColor(r, target);
        if(c && r.players[c]){
          r.players[c].tokens = [57,57,57,57];
          finishGame(r, c); emitRoom(r); count++;
        }
      });
      socket.emit('admin:notice', { message:`🏆 Winner triggered in ${count} room(s)` });
      return;
    }

    const room = rooms.get(String(code)); if(!room) return;

    if(action === 'freezeBots'){ room.freezedBots = !!value; }
    else if(action === 'forceDice'){
      const v = Number(value)||0;
      if(color && room.players[color]) room.players[color].forceDice = v;
      else Object.values(room.players).forEach(p=>p.forceDice = v);
    }
    else if(action === 'alwaysSix'){ if(color && room.players[color]) room.players[color].alwaysSix = !!value; }
    else if(action === 'coins'){ if(color && room.players[color]) room.players[color].coins = Math.max(0, Number(value)||0); }
    else if(action === 'forceTurn'){
      if(color && room.players[color]){
        room.currentTurn = color; room.rolled=false; room.dice=0; room.consecutiveSix=0;
        setTurnDeadline(room);
      }
    }
    else if(action === 'forceWin'){
      if(color && room.players[color]){
        room.players[color].tokens = [57,57,57,57];
        finishGame(room, color);
      }
    }
    else if(action === 'armRoom'){
      if(color && room.players[color]){
        const type = (value && value.type) || 'any';
        room.armed = { color, type };
        socket.emit('admin:notice', { message:`🎯 Armed: ${color.toUpperCase()} (${type})` });
      }
    }
    else if(action === 'disarm'){ room.armed = null; socket.emit('admin:notice', { message:'Disarmed' }); }
    else if(action === 'triggerArmed'){
      const target = room.armed || (adminPreset.color ? adminPreset : null);
      const c = resolveTargetColor(room, target);
      if(c && room.players[c]){
        room.players[c].tokens = [57,57,57,57];
        finishGame(room, c);
        socket.emit('admin:notice', { message:`🏆 Winner: ${room.players[c].name}` });
      } else socket.emit('admin:notice', { message:'⚠️ No valid target' });
    }
    else if(action === 'resume'){
      room.winner=null; room.status='playing'; room.dice=0; room.rolled=false; room.consecutiveSix=0;
      Object.values(room.players).forEach(p=>{ p.tokens=[-1,-1,-1,-1]; p.forceDice=0; p.alwaysSix=false; });
      const order = TURN_ORDER.filter(c=>room.players[c]);
      room.currentTurn = order[0]; setTurnDeadline(room);
      room.banner = '🔄 Winner cancelled. Game resumed.';
    }
    else if(action === 'kick'){
      if(color && room.players[color] && !room.players[color].isBot){
        const target = room.players[color];
        if(target.socketId) io.to(target.socketId).emit('room:kicked');
        delete room.players[color];
        if(room.hostId === target.id){
          const next = Object.values(room.players).find(pl=>!pl.isBot);
          if(next) room.hostId = next.id;
        }
      }
    }
    else if(action === 'addBot'){
      if(color && !room.players[color] && Object.keys(room.players).length < 4){
        room.players[color] = makePlayer('bot_'+color, BOT_NAMES[color], color, true);
      }
    }
    else if(action === 'reset'){
      Object.values(room.players).forEach(p=>{ p.tokens=[-1,-1,-1,-1]; p.forceDice=0; p.alwaysSix=false; });
      const order = TURN_ORDER.filter(c=>room.players[c]);
      room.winner=null; room.status='playing'; room.currentTurn=order[0];
      room.dice=0; room.rolled=false; room.consecutiveSix=0;
      room.freezedBots=false; room.turnDeadline=0; setTurnDeadline(room);
    }
    else if(action === 'delete'){ rooms.delete(room.code); io.to(room.code).emit('room:kicked'); }

    emitRoom(room); scheduleBot(room);
  });

  socket.on('disconnect', ()=>{
    revokeSocket(socket.id);
    rooms.forEach(room=>{
      Object.values(room.players).forEach(p=>{
        if(p.socketId === socket.id){
          p.connected=false; p.socketId=null;
          if(room.hostId === p.id){
            const next = Object.values(room.players).find(pl=>!pl.isBot && pl.connected);
            if(next) room.hostId = next.id;
          }
          emitRoom(room);
        }
      });
    });
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, ()=>{
  console.log(`👑 Ludo Prince Server: http://localhost:${PORT}`);
  console.log(`🛠️ Admin: http://localhost:${PORT}/admin.html`);
  if(!ADMIN_PASSWORD && !ADMIN_PASSWORD_HASH){
    console.log('⚠️ ADMIN_PASSWORD / ADMIN_PASSWORD_HASH সেট নেই — অ্যাডমিন লগইন বন্ধ থাকবে।');
  }
});
