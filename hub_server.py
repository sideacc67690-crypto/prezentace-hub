async def send_rpc(agent_id: str, action: str, payload: dict, timeout: float = 45.0) -> dict:
    agent = AGENTS.get(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Počítač není připojen.")
    req_id = str(uuid.uuid4())
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    agent.pending[req_id] = fut
    try:
        await agent.ws.send_text(json.dumps({"req_id": req_id, "action": action, "payload": payload}))
        res = await asyncio.wait_for(fut, timeout=timeout)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Chyba na vzdáleném PC."))
        return res.get("data", {})
    except asyncio.TimeoutError:
        current = AGENTS.get(agent_id)
        if current is agent:
            AGENTS.pop(agent_id, None)
            try:
                await agent.ws.close(code=1001)
            except Exception:
                pass
        raise HTTPException(
            status_code=504,
            detail="Počítač neodpověděl včas (pravděpodobně je odpojený nebo vytížený).",
        )
    except (WebSocketDisconnect, ConnectionError, RuntimeError, OSError):
        current = AGENTS.get(agent_id)
        if current is agent:
            AGENTS.pop(agent_id, None)
        raise HTTPException(status_code=503, detail="Spojení s počítačem bylo přerušeno.")
    finally:
        agent.pending.pop(req_id, None)
