import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import './Register.css';
import { apiRegister } from '../api/client';

function Register({ setIsAuthenticated }) {
  const [displayName, setDisplayName] = useState(''); // display_name
  const [username, setUsername] = useState(''); // use as username
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(false);
  const redirectTimerRef = useRef(null);
  const navigate = useNavigate();

  const validate = () => {
  if (!displayName || !username || !password) {
      setError('请填写所有字段');
      return false;
    }
  // 允许任意用户名；若你只允许邮箱可打开校验
  // if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
  //   setError('邮箱格式不正确');
  //   return false;
  // }
    if (password.length < 6) {
      setError('密码至少6位');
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
      await apiRegister(username, password, displayName);
      // 注册成功：显示成功弹窗，并跳转到登录
      setSuccess(true);
      redirectTimerRef.current = setTimeout(() => {
        navigate('/login');
      }, 1500);
    } catch (err) {
      const msg = err?.detail || err?.message || '注册失败，请稍后再试';
      setError(String(msg));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    return () => {
      if (redirectTimerRef.current) {
        clearTimeout(redirectTimerRef.current);
      }
    };
  }, []);

  return (
    <>
    <div className="register-wrapper">
      <div className="register-card">
        <div className="brand-badge">Chat<span>App</span></div>
        <h2 className="register-title">创建账号</h2>
        <p className="register-subtitle">加入我们的聊天社区</p>
        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="displayName">昵称</label>
            <input
              id="displayName"
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="输入昵称"
              disabled={loading}
              required
            />
          </div>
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
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少6位"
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
            {loading ? '正在注册...' : '注册'}
          </button>
        </form>
        <div className="extra-links">
          <span>已有账号？<Link to="/login">去登录</Link></span>
        </div>
      </div>
    </div>
    {success && (
      <div style={{
        position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)',
        display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 9999
      }}>
        <div style={{ background: '#fff', borderRadius: 12, padding: '20px 24px', width: 320, boxShadow: '0 8px 24px rgba(0,0,0,0.2)' }}>
          <h3 style={{ margin: '0 0 8px' }}>注册成功</h3>
          <p style={{ margin: '0 0 16px', color: '#555' }}>即将跳转到登录页面…</p>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button
              className="submit-btn"
              onClick={() => { if (redirectTimerRef.current) clearTimeout(redirectTimerRef.current); navigate('/login'); }}
            >
              立即去登录
            </button>
          </div>
        </div>
      </div>
    )}
    </>
  );
}

export default Register;
