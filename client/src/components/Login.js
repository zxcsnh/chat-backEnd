import React, { useState } from 'react';
import './Login.css';
import { useNavigate, Link } from 'react-router-dom';
import './Login.css';
import { apiLogin, setAuthToken, apiSetSignPubKey } from '../api/client';
import { generateECDSAKeyPair, exportPublicKeyToPEM, exportPrivateKeyToPEM } from '../utils/crypto';

function Login({ setIsAuthenticated }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const navigate = useNavigate();

  const validate = () => {
    if (!username || !password) {
      setError('请输入用户名和密码');
      return false;
    }
    if (password.length < 6) {
      setError('密码至少 6 位');
      return false;
    }
    setError(null);
    return true;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!validate()) return;
    setLoading(true);
    try {
      // 使用输入的 username 登录
      const res = await apiLogin(username, password);
      if (!res?.token) throw new Error('no token');
      setAuthToken(res.token);
      // 登录成功后：初始化长生命周期签名密钥（STS 用）
      try {
        const pair = await generateECDSAKeyPair();
        const pubPem = await exportPublicKeyToPEM(pair.publicKey);
        const privPem = await exportPrivateKeyToPEM(pair.privateKey);
        // 上报公钥到后端用于验签；私钥保存在本地
        await apiSetSignPubKey(pubPem);
        localStorage.setItem('signPrivPEM', privPem);
      } catch (e) {
        console.warn('签名密钥初始化失败（将继续使用无签名模式）', e);
      }
      setIsAuthenticated(true);
      navigate('/chat');
    } catch (err) {
      const msg = err?.detail || err?.message || '登录失败，请稍后再试';
      setError(String(msg));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-wrapper">
      <div className="login-card">
        <div className="brand-badge">Chat<span>App</span></div>
        <h2 className="login-title">欢迎登录</h2>
        <p className="login-subtitle">继续你的实时对话体验</p>
        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="username">用户名</label>
            <input
              id="username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="输入用户名"
              disabled={loading}
              required
            />
          </div>
          <div className="form-group">
            <label htmlFor="password">密码</label>
            <div className="password-field">
              <input
                id="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 6 位"
                disabled={loading}
                required
              />
              <button
                type="button"
                className="toggle-btn"
                onClick={() => setShowPassword(p => !p)}
                tabIndex={-1}
              >
                {showPassword ? '隐藏' : '显示'}
              </button>
            </div>
          </div>
          {error && <div className="error-msg" role="alert">{error}</div>}
          <button type="submit" className="submit-btn" disabled={loading}>
            {loading ? '正在登录...' : '登录'}
          </button>
        </form>
        <div className="extra-links">
          <span>没有账号？<Link to="/register">去注册</Link></span>
        </div>
      </div>
    </div>
  );
}

export default Login;
