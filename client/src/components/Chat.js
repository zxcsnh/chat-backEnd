import React, { useState, useEffect, useRef } from 'react';
import './Chat.css';
import { apiUserList, clearAuthToken, buildWsUrl, getAuthToken, apiGetUserProfile, apiGetSignPubKey } from '../api/client';
import { useNavigate } from 'react-router-dom';
import {
  encryptAESGCM,
  decryptAESGCM,
  generateECDHKeyPair,
  exportECDHPublicKeyRawBase64,
  importECDHPublicKeyRawBase64,
  deriveAESKeyFromECDH,
  importHMACKeyRaw,
  hmacToBytes,
  kdfChainStep,
  kdfRoot
} from '../utils/crypto';
import { signECDSA, verifyECDSA, importPrivateKeyFromPEM, importPublicKeyFromPEM } from '../utils/crypto';

function Chat() {
  const navigate = useNavigate();
  // Sidebar resize state (use ref for immediate event handler visibility)
  const resizingSidebarRef = useRef(false);
  const [sidebarWidth, setSidebarWidth] = useState(280);
  const sidebarRef = useRef(null);
  const startXRef = useRef(0);
  const startWidthRef = useRef(0);

  // Input panel resize state
  const [isResizingInput, setIsResizingInput] = useState(false); // UI state only
  const resizingInputRef = useRef(false);
  const [inputHeight, setInputHeight] = useState(140); // initial height of input panel (px)
  const startYRef = useRef(0);
  const startInputHeightRef = useRef(0);
  const chatAreaRef = useRef(null);
  const [users, setUsers] = useState([]);
  const [profile, setProfile] = useState(null);
  const [currentUser, setCurrentUser] = useState(null); // selected peer user
  const [messages, setMessages] = useState({}); // {peerId: [{message_id, sender_id, content, time}]}
  const [newMessage, setNewMessage] = useState('');
  const [error, setError] = useState(null);
  const messagesRef = useRef({});
  const messagesEndRef = useRef(null);
  const messagesContainerRef = useRef(null);
  const wsRef = useRef(null);
  const currentConvRef = useRef({ peerId: null, conversationId: null });
  const wsReadyRef = useRef(false);
  const wsQueueRef = useRef([]);
  const lastSentContentRef = useRef('');
  // 发起方握手临时 ECDH 密钥对缓存：peerId -> { publicKey, privateKey }
  const ecdhInitRef = useRef(new Map());
  // 长期签名私钥（登录后初始化并导入）
  const signPrivRef = useRef(null);
  // 对端签名公钥缓存 userId->CryptoKey
  const signPubCacheRef = useRef(new Map());

  // STS 消息拼接（确保两端一致）
  const buildSTSMessage = (senderId, recipientId, ephPubB64) => `sts-v1|${senderId}|${recipientId}|${ephPubB64}`;

  // 取对端签名公钥（带缓存）
  const getPeerSignPubKey = async (userId) => {
    const cache = signPubCacheRef.current.get(userId);
    if (cache) return cache;
    // const res = await apiGetSignPubKey(userId);
    const user = usersRef.current.find(u => u.id === userId);
    const res = user.pubkey || '';
    const pem = typeof res === 'string' ? res : (res?.pem || '');
    if (!pem) throw new Error('缺少对端签名公钥');
    const key = await importPublicKeyFromPEM(pem);
    signPubCacheRef.current.set(userId, key);
    return key;
  };

  // 发送 WS 消息：未连接则入队等待
  const wsSend = (obj) => {
    const ws = wsRef.current;
    const data = JSON.stringify(obj);
    if (ws && ws.readyState === WebSocket.OPEN) {
      try { ws.send(data); } catch { }
    } else {
      wsQueueRef.current.push(data);
    }
  };

  // 在对话中追加一条“分割线”提示
  const addDivider = (peerId, text) => {
    const item = {
      message_id: Math.random(),
      sender_id: null,
      content: text,
      time: new Date().toISOString(),
      type: 'divider',
    };
    setMessages(prev => ({ ...prev, [peerId]: [...(prev[peerId] || []), item] }));
  };

  // 按用户ID不可变更新用户对象
  const updateUser = (userId, mutator) => {
    setUsers(prev => prev.map(u => {
      if (u.id !== userId) return u;
      const draft = { ...u };
      mutator(draft);
      return draft;
    }));
  };

  // load current profile and users
  useEffect(() => {
    let canceled = false;
    console.log("加载用户列表");
    (async () => {
      try {
        const profileData = await apiGetUserProfile();
        console.log("加载个人信息", profileData);
        if (canceled) return;
        setProfile(profileData);
        const list = await apiUserList();
        if (canceled) return;
        const mapped = (list || [])
          .filter(u => u.id !== profileData.id)
          .map(u => ({
            id: u.id, name: u.display_name || u.username,
            status: u.status || '',
            avatar: (u.display_name || u.username || '?').slice(0, 1).toUpperCase(),
            pubkey: u.pubkey || '',
            e2ee: false,
            // ECDH
            self_ecdh_pub_key: '',
            self_ecdh_priv_key: '',
            remote_ecdh_pub_key: '',
            // Double Ratchet state
            rootKey: null,        // HMAC key
            sendCK: null,         // HMAC key for send chain
            recvCK: null,         // HMAC key for receive chain
            sendN: 0,             // sent messages on current chain
            recvN: 0,             // received messages on current chain
            isInitiator: null,    // boolean
          }));
        setUsers(mapped);
      } catch (e) {
        setError(e?.detail || e?.message || '加载用户失败');
      }
    })();
    return () => { canceled = true; };
  }, []);

  // pick first user when users list loads and no selection yet
  useEffect(() => {
    if (!currentUser && users.length) {
      setCurrentUser(users[0]);
    }
  }, [users, currentUser]);

  const usersRef = useRef([]);
  useEffect(() => { usersRef.current = users; }, [users]);
  const profileRef = useRef({});
  useEffect(() => { profileRef.current = profile; }, [profile]);
  // 导入长期签名私钥
  useEffect(() => {
    (async () => {
      try {
        const pem = localStorage.getItem('signPrivPEM');
        if (pem) {
          const key = await importPrivateKeyFromPEM(pem);
          signPrivRef.current = key;
        }
      } catch (e) {
        console.warn('签名私钥导入失败', e);
      }
    })();
  }, []);
  // connect WS once
  useEffect(() => {
    const token = getAuthToken();
    if (!token) return;
    const url = buildWsUrl(`/ws?token=${encodeURIComponent(token)}`);
    const ws = new WebSocket(url);
    wsRef.current = ws;
    ws.onopen = () => {
      wsReadyRef.current = true;
      // flush queued sends
      if (wsQueueRef.current.length) {
        const q = wsQueueRef.current;
        wsQueueRef.current = [];
        for (const payload of q) {
          try {
            ws.send(payload);
          } catch (e) {
            console.error("WebSocket send error:", e);
          }
        }
      }
    };
    ws.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        console.log("收到ws消息", msg);
        if (msg.type === 'welcome') {
          console.log("建立ws连接");
          return;
        }
        if (msg.type === 'msg/recv') {
          const peerId = msg.sender_id;
          const item = { message_id: msg.message_id, sender_id: msg.sender_id, content: msg.content, time: msg.time };
          setMessages(prev => ({ ...prev, [peerId]: [...(prev[peerId] || []), item] }));
          return;
        }
        if (msg.type === 'msg/sent') {
          const peerId = msg.recipient;
          const item = { message_id: msg.message_id, sender_id: profileRef.current.id, content: lastSentContentRef.current, time: msg.time };
          setMessages(prev => ({ ...prev, [peerId]: [...(prev[peerId] || []), item] }));
          return;
        }
        if (msg.type === 'msg/list') {
          const items = (msg.items || []).map(r => ({ message_id: r.message_id, sender_id: r.sender_id, content: r.content, time: r.time }));
          const convPeer = currentConvRef.current.peerId;
          setMessages(prev => ({ ...prev, [convPeer]: items }));
          requestAnimationFrame(() => {
            const el = messagesContainerRef.current;
            if (el) el.scrollTop = el.scrollHeight;
          });
          return;
        }

        // E2EE：收到握手请求（syn）
        if (msg.type === 'e2ee/syn') {
          const user = usersRef.current.find(u => u.id === msg.sender_id);
          if (!user) return;
          (async () => {
            // STS：验签对端发送的临时公钥
            try {
              const peerSign = await getPeerSignPubKey(msg.sender_id);
              console.log(peerSign)
              const ok = await verifyECDSA(peerSign, buildSTSMessage(msg.sender_id, profileRef.current.id, msg.public_key), msg.sig || '');
              if (!ok) {
                setError('E2EE 握手验签失败');
                return;
              }
            } catch (e) {
              setError('无法获取或验证对端签名公钥');
              return;
            }
            // 生成本端密钥对，导入对端公钥
            const { publicKey, privateKey } = await generateECDHKeyPair();
            const remotePub = await importECDHPublicKeyRawBase64(msg.public_key);
            // 使用“本地私钥 + 远端公钥”立即派生共享密钥，避免读取尚未生效的状态
            const sharedAES = await deriveAESKeyFromECDH(privateKey, remotePub);
            const sharedRaw = await crypto.subtle.exportKey('raw', sharedAES);
            const rootKey = await importHMACKeyRaw(sharedRaw);
            const seedInit = await hmacToBytes(rootKey, new TextEncoder().encode('ck:init'));
            const seedResp = await hmacToBytes(rootKey, new TextEncoder().encode('ck:resp'));
            // 响应方：send 使用 resp，recv 使用 init
            const sendCK = await importHMACKeyRaw(seedResp.buffer);
            const recvCK = await importHMACKeyRaw(seedInit.buffer);
            // 将所有状态一次性写入，减少竞态
            updateUser(user.id, d => {
              Object.assign(d, {
                e2ee: true,
                self_ecdh_pub_key: publicKey,
                self_ecdh_priv_key: privateKey,
                remote_ecdh_pub_key: remotePub,
                rootKey,
                sendCK,
                recvCK,
                sendN: 0,
                recvN: 0,
                isInitiator: false,
              });
            });
            const myPubB64 = await exportECDHPublicKeyRawBase64(publicKey);
            // STS：对本端临时公钥签名
            if (!signPrivRef.current) { setError('本地签名私钥缺失，请重新登录'); return; }
            const sig = await signECDSA(signPrivRef.current, buildSTSMessage(profileRef.current.id, msg.sender_id, myPubB64));
            wsSend({ type: 'e2ee/synack', sender_id: profileRef.current.id, recipient: msg.sender_id, public_key: myPubB64, sig });
          })();
          return;
        }
        // 接收同意连接请求
        if (msg.type === 'e2ee/synack') { // 得到对方的ECDH公钥
          const user = usersRef.current.find(u => u.id === msg.sender_id);
          (async () => {
            // STS：验签对端的临时公钥
            try {
              const peerSign = await getPeerSignPubKey(msg.sender_id);
              const ok = await verifyECDSA(peerSign, buildSTSMessage(msg.sender_id, profileRef.current.id, msg.public_key), msg.sig || '');
              if (!ok) { setError('E2EE 同步验签失败'); return; }
            } catch (e) {
              setError('无法获取或验证对端签名公钥');
              return;
            }
            // 取出我们在发起时已生成并保存在 state 的本地私钥
            const local = usersRef.current.find(u => u.id === user.id);
            let myPriv = local?.self_ecdh_priv_key;
            if (!myPriv) {
              const pair = ecdhInitRef.current.get(user.id);
              myPriv = pair?.privateKey;
            }
            const remotePub = await importECDHPublicKeyRawBase64(msg.public_key);
            // 立即派生共享密钥，避免依赖后续 state 更新
            const sharedAES = await deriveAESKeyFromECDH(myPriv, remotePub);
            const sharedRaw = await crypto.subtle.exportKey('raw', sharedAES);
            const rootKey = await importHMACKeyRaw(sharedRaw);
            const seedInit = await hmacToBytes(rootKey, new TextEncoder().encode('ck:init'));
            const seedResp = await hmacToBytes(rootKey, new TextEncoder().encode('ck:resp'));
            // 发起方：send 使用 init，recv 使用 resp
            const sendCK = await importHMACKeyRaw(seedInit.buffer);
            const recvCK = await importHMACKeyRaw(seedResp.buffer);
            updateUser(user.id, d => {
              Object.assign(d, {
                remote_ecdh_pub_key: remotePub,
                rootKey,
                sendCK,
                recvCK,
                sendN: 0,
                recvN: 0,
                isInitiator: true,
                e2ee: true,
              });
            });
            // 握手完成，清理临时对
            ecdhInitRef.current.delete(user.id);
            wsSend({ type: 'e2ee/ack', recipient: msg.sender_id, sender_id: profileRef.current.id });
            // 标记：已开启加密通讯（我们是发起方）
            addDivider(user.id, '—— 已开启加密通讯 ——');
          })();
          return;
        }
        // 接收同意-同意连接请求-请求
        if (msg.type === 'e2ee/ack') {
          // 标记：已开启加密通讯（我们是响应方，收到对端 ack）
          addDivider(msg.sender_id, '—— 已开启加密通讯 ——');
          return;
        }

        // E2EE发送
        if (msg.type === 'e2ee/send') {
          try {
            // 收到加密后的信息（按接收链逐条派生密钥）
            const user = usersRef.current.find(u => u.id === msg.sender_id);
            const cipherBase64 = msg.cipherBase64;
            const ivBase64 = msg.ivBase64;
            const seq = msg.seq ?? 0;

            if (!user.recvCK) throw new Error('接收链未初始化');
            if (seq !== user.recvN) {
              // 简单丢包/乱序检测
              wsSend({ type: 'error', sender_id: profileRef.current.id, recipient: msg.sender_id, content: '消息序号不匹配', time: new Date().toISOString() });
              return;
            }

            const { messageKey, nextChainKey } = await kdfChainStep(user.recvCK);
            const plaintext = await decryptAESGCM(messageKey, cipherBase64, ivBase64);
            updateUser(user.id, d => { d.recvCK = nextChainKey; d.recvN = d.recvN + 1; });

            const peerId = msg.sender_id;
            const message_id = Math.random();
            const item = { message_id: message_id, sender_id: msg.sender_id, content: plaintext, time: msg.time };
            setMessages(prev => ({ ...prev, [peerId]: [...(prev[peerId] || []), item] }));
            wsSend({ type: 'e2ee/recv', sender_id: profileRef.current.id, recipient: msg.sender_id, ack: seq, time: new Date().toISOString() });
          }
          catch (e) {
            console.log(e);
          }
          return;
        }
        if (msg.type === 'e2ee/recv') {
          return;
        }
        // 处理对端发起的 DH 轮换（重置根密钥与链）
        if (msg.type === 'e2ee/rekey') {
          try {
            const user = usersRef.current.find(u => u.id === msg.sender_id);
            // STS：验签对端换根用的临时公钥
            try {
              const peerSign = await getPeerSignPubKey(msg.sender_id);
              const ok = await verifyECDSA(peerSign, buildSTSMessage(msg.sender_id, profileRef.current.id, msg.public_key), msg.sig || '');
              if (!ok) { setError('对端换根验签失败'); return; }
            } catch (e) {
              setError('无法获取或验证对端签名公钥');
              return;
            }
            // 本地导入对端新公钥，直接用当前私钥派生，避免读取尚未生效的 state
            const remotePub = await importECDHPublicKeyRawBase64(msg.public_key);
            const myPriv = user.self_ecdh_priv_key;
            const prevRoot = user.rootKey;
            const initiator = user.isInitiator;
            const sharedAES = await deriveAESKeyFromECDH(myPriv, remotePub);
            const sharedRaw = await crypto.subtle.exportKey('raw', sharedAES);
            const newRoot = await kdfRoot(prevRoot, sharedRaw);
            const seedInit = await hmacToBytes(newRoot, new TextEncoder().encode('ck:init'));
            const seedResp = await hmacToBytes(newRoot, new TextEncoder().encode('ck:resp'));
            const sendCK = await importHMACKeyRaw(initiator ? seedInit.buffer : seedResp.buffer);
            const recvCK = await importHMACKeyRaw(initiator ? seedResp.buffer : seedInit.buffer);
            updateUser(user.id, d => {
              Object.assign(d, {
                remote_ecdh_pub_key: remotePub,
                rootKey: newRoot,
                sendCK,
                recvCK,
                sendN: 0,
                recvN: 0,
              });
            });
            wsSend({ type: 'e2ee/rekey-ack', sender_id: profileRef.current.id, recipient: msg.sender_id });
          } catch (e) {
            console.error('处理 rekey 失败', e);
          }
          return;
        }

        // 接到断开连接的请求
        if (msg.type === 'e2ee/fin') {
          const user = usersRef.current.find(u => u.id === msg.sender_id);
          if (!user) return;
          // 标记：对方已关闭加密通讯
          addDivider(user.id, '—— 对方已关闭加密通讯 ——');
          // 清理临时 ECDH
          ecdhInitRef.current.delete(user.id);
          updateUser(user.id, d => {
            d.e2ee = false;
            d.self_ecdh_pub_key = '';
            d.self_ecdh_priv_key = '';
            d.remote_ecdh_pub_key = '';
            d.rootKey = null;
            d.sendCK = null;
            d.recvCK = null;
            d.sendN = 0;
            d.recvN = 0;
            d.isInitiator = null;
          });
          return;
        }

        if (msg.type === 'error') {
          setError(msg.content || 'WS 错误');
          return;
        }

      } catch { }
    };
    ws.onerror = () => {
      setError('WS 连接错误');
    };
    ws.onclose = () => {
      console.log('WebSocket 连接已关闭');
      wsRef.current = null;
      wsReadyRef.current = false;
    };
    return () => { try { ws.close(); } catch { } };
  }, []);

  // 切换用户时，重新拉取历史记录
  useEffect(() => {
    if (!currentUser || !wsRef.current) return;
    currentConvRef.current = { peerId: currentUser.id, conversationId: null };
    try {
      wsSend({ type: 'msg/get', recipient: currentUser.id, after_id: 0, limit: 50 });
    } catch (e) {
      // ignore
      console.error('拉取消息失败:', e);
    }
  }, [currentUser]);

  // keep ref synced for potential future use
  useEffect(() => { messagesRef.current = messages; }, [messages]);

  const sendMessage = async () => {
    const trimmed = newMessage.trim();
    if (!trimmed || !currentUser) return;
    try {
      lastSentContentRef.current = trimmed;
      const user = usersRef.current.find(u => u.id === currentUser.id);
      if (user.e2ee === false) {
        // 发送明文
        wsSend({
          type: 'msg/send',
          recipient: currentUser.id,
          content: trimmed
        });
      } else {
        if (!user.sendCK) throw new Error('发送链未初始化');
        const { messageKey, nextChainKey } = await kdfChainStep(user.sendCK);
        const { cipherBase64, ivBase64 } = await encryptAESGCM(messageKey, trimmed);
        wsSend({
          type: 'e2ee/send',
          sender_id: profileRef.current.id,
          recipient: currentUser.id,
          cipherBase64,
          ivBase64,
          time: new Date().toISOString(),
          seq: user.sendN,
        });
        const nextN = user.sendN + 1;
        updateUser(user.id, d => { d.sendCK = nextChainKey; d.sendN = nextN; });

        // 每发送 10 条，发起一次 DH 轮换并替换根密钥
        if (nextN > 0 && nextN % 10 === 0) {
          (async () => {
            try {
              const { publicKey, privateKey } = await generateECDHKeyPair();
              const latest = usersRef.current.find(u => u.id === user.id);
              // 使用“新私钥 + 现有对端公钥”派生
              const sharedAES = await deriveAESKeyFromECDH(privateKey, latest.remote_ecdh_pub_key);
              const sharedRaw = await crypto.subtle.exportKey('raw', sharedAES);
              const newRoot = await kdfRoot(latest.rootKey, sharedRaw);
              const seedInit = await hmacToBytes(newRoot, new TextEncoder().encode('ck:init'));
              const seedResp = await hmacToBytes(newRoot, new TextEncoder().encode('ck:resp'));
              const sendCK = await importHMACKeyRaw(latest.isInitiator ? seedInit.buffer : seedResp.buffer);
              const recvCK = await importHMACKeyRaw(latest.isInitiator ? seedResp.buffer : seedInit.buffer);
              // 一次性落盘新私钥、公钥和新的链
              updateUser(user.id, d => {
                Object.assign(d, {
                  self_ecdh_pub_key: publicKey,
                  self_ecdh_priv_key: privateKey,
                  rootKey: newRoot,
                  sendCK,
                  recvCK,
                  sendN: 0,
                  recvN: 0,
                });
              });
              const pubB64 = await exportECDHPublicKeyRawBase64(publicKey);
              // STS：对换根临时公钥签名
              if (!signPrivRef.current) { setError('本地签名私钥缺失，请重新登录'); return; }
              const sig = await signECDSA(signPrivRef.current, buildSTSMessage(profileRef.current.id, currentUser.id, pubB64));
              wsSend({ type: 'e2ee/rekey', sender_id: profileRef.current.id, recipient: currentUser.id, public_key: pubB64, sig });
            } catch (e) {
              console.error('DH 轮换失败', e);
            }
          })();
        }

        const peerId = currentUser.id;
        const message_id = Math.random();
        const item = { message_id: message_id, sender_id: profileRef.current.id, content: trimmed, time: new Date().toISOString() };
        setMessages(prev => ({ ...prev, [peerId]: [...(prev[peerId] || []), item] }));
      }
      setNewMessage('');
    } catch (e) {
      console.error('发送消息失败:', e);
      setError('发送失败');
    }
  };

  const handleStartE2EE = () => {
    console.log("开始建立 E2EE 连接");
    const peerId = currentUser?.id;
    if (!peerId) return;
    // 生成密钥对并发送 syn
    generateECDHKeyPair().then(async ({ publicKey, privateKey }) => {
      try {
        const b64 = await exportECDHPublicKeyRawBase64(publicKey);
        // 本地标记 e2ee=true 并保存本端 ECDH
        updateUser(peerId, d => {
          d.e2ee = true;
          d.self_ecdh_pub_key = publicKey;
          d.self_ecdh_priv_key = privateKey;
        });
  // 缓存一份，避免状态未就绪
  try { ecdhInitRef.current.set(peerId, { publicKey, privateKey }); } catch {}
  // STS：对临时公钥签名
  if (!signPrivRef.current) { setError('本地签名私钥缺失，请重新登录'); return; }
  const sig = await signECDSA(signPrivRef.current, `sts-v1|${profileRef.current.id}|${peerId}|${b64}`);
  wsSend({ type: 'e2ee/syn', sender_id: profileRef.current.id, recipient: peerId, public_key: b64, sig });
        console.log("已发送 E2EE 连接请求给用户", peerId);
        // 本地提示：正在建立加密通讯
        addDivider(peerId, '—— 正在建立加密通讯 ——');
      } catch (e) {
        console.error('启动 E2EE 失败', e);
      }
    });
  };

  const handleStopE2EE = () => {
    // 断开E2EE
    const user = users.find(u => u.id === currentUser.id);
    updateUser(user.id, d => {
      d.e2ee = false;
      d.self_ecdh_pub_key = '';
      d.self_ecdh_priv_key = '';
      d.remote_ecdh_pub_key = '';
      d.rootKey = null;
      d.sendCK = null;
      d.recvCK = null;
      d.sendN = 0;
      d.recvN = 0;
      d.isInitiator = null;
    });
    addDivider(user.id, '—— 已关闭加密通讯 ——');
    wsSend({ type: 'e2ee/fin', sender_id: profileRef.current.id, recipient: currentUser.id });
  };

  const handleSendMessage = (e) => {
    e.preventDefault();
    sendMessage();
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  const handleUserClick = (user) => {
    setCurrentUser(user);
  };

  const startResizeSidebar = (e) => {
    e.preventDefault();
    resizingSidebarRef.current = true;
    startXRef.current = e.clientX;
    startWidthRef.current = sidebarRef.current.offsetWidth;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    document.addEventListener('mousemove', handleMouseMoveSidebar);
    document.addEventListener('mouseup', stopResizeSidebar);
  };

  const handleMouseMoveSidebar = (e) => {
    if (!resizingSidebarRef.current) return;
    e.preventDefault();
    const newWidth = startWidthRef.current + e.clientX - startXRef.current;
    setSidebarWidth(Math.min(Math.max(180, newWidth), 420));
  };

  const stopResizeSidebar = () => {
    resizingSidebarRef.current = false;
    document.body.style.cursor = '';
    document.body.style.userSelect = '';
    document.removeEventListener('mousemove', handleMouseMoveSidebar);
    document.removeEventListener('mouseup', stopResizeSidebar);
  };

  // Input panel vertical resize handlers
  const startResizeInput = (e) => {
    e.preventDefault();
    setIsResizingInput(true);
    resizingInputRef.current = true;
    startYRef.current = e.clientY;
    startInputHeightRef.current = inputHeight;
    document.body.style.cursor = 'row-resize';
    document.body.style.userSelect = 'none';
    document.addEventListener('mousemove', handleMouseMoveInput);
    document.addEventListener('mouseup', stopResizeInput);
  };

  const handleMouseMoveInput = (e) => {
    if (!resizingInputRef.current) return;
    e.preventDefault();
    // 期望：向上拖动 -> 输入区高度增大；向下拖动 -> 输入区高度减小
    const delta = startYRef.current - e.clientY; // 向上拖动 delta>0
    const proposed = startInputHeightRef.current + delta; // 直接加 delta 反转原逻辑
    const containerHeight = chatAreaRef.current?.clientHeight || window.innerHeight;
    const maxHeight = Math.min(Math.max(containerHeight * 0.6, 320), 520);
    const clamped = Math.min(Math.max(150, proposed), maxHeight);
    setInputHeight(clamped);
  };

  const stopResizeInput = () => {
    setIsResizingInput(false);
    resizingInputRef.current = false;
    document.body.style.cursor = '';
    document.body.style.userSelect = '';
    document.removeEventListener('mousemove', handleMouseMoveInput);
    document.removeEventListener('mouseup', stopResizeInput);
  };

  return (
    <div className="chat-container">
      <div
        className="user-list"
        ref={sidebarRef}
        style={{ width: `${sidebarWidth}px` }}
      >
        <div
          className="resize-handle"
          onMouseDown={startResizeSidebar}
        />
        <div className="user-list-container">
          {users.map(user => (
            <div
              key={user.id}
              className={`user-item ${currentUser?.id === user.id ? 'active' : ''}`}
              onClick={() => handleUserClick(user)}
            >
              <div className="user-avatar">{user.avatar}</div>
              <div className="user-info">
                <div className="user-name">{user.name}</div>
                <div className="user-status">{user.status}</div>
              </div>
            </div>
          ))}
        </div>
        <button
          onClick={() => { try { clearAuthToken(); localStorage.removeItem('signPrivPEM');} catch { }; navigate('/login', { replace: true }); }}
          style={{ marginBottom: '40px' }}
          title="退出登录"
        >
          退出登录
        </button>
      </div>
      <div className="chat-area" ref={chatAreaRef}>
        {currentUser && (
          <>
            <div className="chat-header">
              <div className="chat-title">{currentUser.name}</div>
            </div>
            <div className="messages-container" ref={messagesContainerRef}>
              {(messages[currentUser.id] || []).map((m) => (
                m.type === 'divider' ? (
                  <div key={m.message_id} className="message-divider">
                    <span className="divider-text">{m.content}</span>
                  </div>
                ) : (
                  <div
                    key={m.message_id}
                    className={`message ${m.sender_id === currentUser.id ? 'message-other' : 'message-self'}`}
                  >
                    <div className="message-content">{m.content}</div>
                    <div className="message-time">{new Date(m.time).toLocaleTimeString()}</div>
                  </div>
                )
              ))}
              <div ref={messagesEndRef} />
            </div>
            <div
              className={`message-input ${isResizingInput ? 'resizing' : ''}`}
              style={{ height: `${inputHeight}px` }}
            >
              <div
                className="input-resize-handle"
                onMouseDown={startResizeInput}
                title="拖动调整输入区高度"
              >
                <div className="handle-bar" />
              </div>
              <button onClick={handleStartE2EE}>
                开始e2ee
              </button>
              <button onClick={handleStopE2EE}>
                结束e2ee
              </button>
              <form onSubmit={handleSendMessage}>
                <textarea
                  value={newMessage}
                  onChange={(e) => setNewMessage(e.target.value)}
                  onKeyDown={handleKeyDown}
                  placeholder="输入消息... (Enter 发送 / Shift+Enter 换行)"
                  rows={3}
                />
                {error && <div className="error-msg" role="alert" style={{ marginTop: 8 }}>{error}</div>}
                <button
                  type="submit"
                  className="send-button"
                  disabled={!newMessage.trim()}
                  aria-label="发送消息 (Enter)"
                  title="发送 (Enter)"
                >
                  发送
                </button>
              </form>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

export default Chat;
