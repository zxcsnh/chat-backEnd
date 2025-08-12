# Chat FastAPI 示例

一个最小可运行的 FastAPI 项目，使用 `uv` 进行依赖与脚本管理。

## 结构

```
pyproject.toml
uv.lock
main.py
README.md
```

## 运行方式

开发（自动重载）：

```powershell
uv run dev
```

或直接：

```powershell
uv run fastapi dev
```

生产（单机多 worker 示例）：

```powershell
uv run prod
```

自定义（显式 uvicorn 参数）：

```powershell
uv run uvicorn main:app --host 0.0.0.0 --port 8000 --workers 2
```

## API 端点

| 方法 | 路径 | 描述 |
|------|------|------|
| GET  | / | 欢迎信息 |
| GET  | /healthz | 健康检查 |
| GET  | /items/{item_id}?q=xxx | 示例查询 |
| POST | /echo | 回显文本并返回长度 |

示例请求：

```powershell
curl -X POST http://127.0.0.1:8000/echo -H "Content-Type: application/json" -d '{"text":"hello"}'
```

响应：

```json
{"text":"hello","length":5}
```

交互文档：

- Swagger UI: http://127.0.0.1:8000/docs
- ReDoc: http://127.0.0.1:8000/redoc

## 依赖管理

添加依赖：

```powershell
uv add requests
```

升级某个依赖：

```powershell
uv lock --upgrade requests
```

导出 requirements.txt（可用于非 uv 环境）：

```powershell
uv export > requirements.txt
```

## 备注

`main.py` 中可调用 `python main.py` 启动一个带自动重载的开发服务器（由 uvicorn 实现），但推荐使用脚本统一。

---
如需增加数据库/认证/测试等功能，可继续提出需求。
