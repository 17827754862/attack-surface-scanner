import { useEffect, useRef, useState } from "react";
import { Bot, MessageSquareText, Plus, Send, X } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { api } from "../api";


const INITIAL_MESSAGE = {
  role: "assistant",
  text: "可以问我资产风险、任务结论、扫描策略或工具用途。",
};


export default function AssistantDock() {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [messages, setMessages] = useState([INITIAL_MESSAGE]);
  const [suggestions, setSuggestions] = useState([
    "哪些资产风险最高？",
    "四种 Agent 架构有什么区别？",
  ]);
  const scrollRef = useRef(null);
  const location = useLocation();
  const taskMatch = location.pathname.match(/^\/tasks\/([^/]+)/);
  const taskId = taskMatch?.[1] || null;

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, open]);

  async function send(message = input) {
    const value = message.trim();
    if (!value || sending) return;
    setMessages((current) => [...current, { role: "user", text: value }]);
    setInput("");
    setSending(true);
    try {
      const result = await api("/api/assistant/chat", {
        method: "POST",
        body: JSON.stringify({ message: value, task_id: taskId }),
      });
      setMessages((current) => [
        ...current,
        { role: "assistant", text: result.answer, mode: result.mode },
      ]);
      if (result.suggestions?.length) setSuggestions(result.suggestions.slice(0, 3));
    } catch (error) {
      setMessages((current) => [
        ...current,
        { role: "assistant", text: `助手暂时不可用：${error.message}`, error: true },
      ]);
    } finally {
      setSending(false);
    }
  }

  return (
    <>
      <button
        type="button"
        className={`assistant-trigger${open ? " active" : ""}`}
        onClick={() => setOpen((value) => !value)}
        aria-label="打开 AI 安全助手"
      >
        {open ? <X size={19} /> : <MessageSquareText size={19} />}
        <span>AI 助手</span>
      </button>

      {open && (
        <aside className="assistant-dock" aria-label="AI 安全助手">
          <header className="assistant-head">
            <div>
              <span className="assistant-kicker">SAFETY COPILOT</span>
              <strong>项目 AI 助手</strong>
            </div>
            <span className="assistant-status"><i />Online</span>
          </header>

          <div className="assistant-messages" ref={scrollRef}>
            {messages.map((message, index) => (
              <div
                key={`${message.role}-${index}`}
                className={`assistant-message ${message.role}${message.error ? " error" : ""}`}
              >
                {message.role === "assistant" && <Bot size={14} />}
                <div>
                  <p>{message.text}</p>
                  {message.mode && <span>{message.mode === "llm" ? "LLM" : "RULES"}</span>}
                </div>
              </div>
            ))}
            {sending && (
              <div className="assistant-message assistant">
                <Bot size={14} />
                <div><p>正在分析当前上下文...</p></div>
              </div>
            )}
          </div>

          <div className="assistant-suggestions">
            {suggestions.map((item) => (
              <button type="button" key={item} onClick={() => send(item)}>
                {item}
              </button>
            ))}
          </div>

          <form
            className="assistant-compose"
            onSubmit={(event) => {
              event.preventDefault();
              send();
            }}
          >
            <input
              value={input}
              onChange={(event) => setInput(event.target.value)}
              placeholder="询问风险、报告或扫描策略"
              aria-label="向 AI 助手提问"
            />
            <button type="submit" disabled={!input.trim() || sending} aria-label="发送">
              <Send size={15} />
            </button>
          </form>
          <footer className="assistant-foot">
            <Link to="/scan" onClick={() => setOpen(false)}>
              <Plus size={12} />
              新建扫描
            </Link>
            <span>仅读取当前授权上下文</span>
          </footer>
        </aside>
      )}
    </>
  );
}
