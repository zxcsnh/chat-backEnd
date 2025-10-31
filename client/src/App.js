import { BrowserRouter as Router, Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import { useEffect, useState } from 'react';
import Login from './components/Login';
import Register from './components/Register';
import Chat from './components/Chat';
import { getAuthToken, setUnauthorizedHandler, clearAuthToken } from './api/client';

function App() {
  // Register a global handler to catch 401 and redirect to login
  const Guard = () => {
    const navigate = useNavigate();
    useEffect(() => {
      setUnauthorizedHandler(({ status, detail }) => {
        // optional: display a toast here
        try { clearAuthToken(); } catch {}
        setIsAuthenticated(false);
        navigate('/login', { replace: true, state: { reason: 'unauthorized', detail } });
      });
      return () => setUnauthorizedHandler(null);
    }, [navigate]);
    return null;
  };

  // const [isAuthenticated, setIsAuthenticated] = useState(false);
  // useEffect(() => {
  //   // recover token state
  //   setIsAuthenticated(!!getAuthToken());
  // }, []);

  // return (
  //   <Router>
  //     <div className="App">
  // <Guard />
  // <Routes>
  //         <Route 
  //           path="/login" 
  //           element={!isAuthenticated ? 
  //             <Login setIsAuthenticated={setIsAuthenticated} /> : 
  //             <Navigate to="/chat" />} 
  //         />
  //         <Route 
  //           path="/register" 
  //           element={!isAuthenticated ? 
  //             <Register setIsAuthenticated={setIsAuthenticated} /> : 
  //             <Navigate to="/chat" />} 
  //         />
  //         <Route 
  //           path="/chat" 
  //           element={isAuthenticated ? 
  //             <Chat /> : 
  //             <Navigate to="/login" />} 
  //         />
  //         <Route path="/" element={<Navigate to={isAuthenticated ? '/chat' : '/login'} />} />
  //       </Routes>
  //     </div>
  //   </Router>
  // );
  const [isAuthenticated, setIsAuthenticated] = useState(null); // null 表示未初始化

  useEffect(() => {
    setIsAuthenticated(!!getAuthToken());
  }, []);

  if (isAuthenticated === null) {
    return <div>Loading...</div>; // 或者空元素
  }

  return (
    <Router>
      <Guard />
      <Routes>
        <Route 
          path="/login" 
          element={!isAuthenticated ? <Login setIsAuthenticated={setIsAuthenticated} /> : <Navigate to="/chat" />} 
        />
        <Route 
          path="/register" 
          element={!isAuthenticated ? <Register setIsAuthenticated={setIsAuthenticated} /> : <Navigate to="/chat" />} 
        />
        <Route 
          path="/chat" 
          element={isAuthenticated ? <Chat /> : <Navigate to="/login" />} 
        />
        <Route path="/" element={<Navigate to={isAuthenticated ? '/chat' : '/login'} />} />
      </Routes>
    </Router>
  );
}

export default App;
