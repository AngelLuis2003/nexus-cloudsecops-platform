import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { FormEvent } from "react";
import { Bot, ChevronDown, Pause, Play, Send, ShieldCheck, Sparkles, Square, Volume2, X } from "lucide-react";
import { apiFetch } from "./api";
import "./NexusAIAssistant.css";

type ChatMessage = { role: "user" | "assistant"; content: string };
type ChatResponse = { answer: string; mode: "ai" | "knowledge"; sources: string[] };

function readableError(value: unknown): string | null {
  if (typeof value === "string") return value.trim() || null;
  if (Array.isArray(value)) {
    const messages = value.map(readableError).filter((item): item is string => Boolean(item));
    return messages.length ? messages.join("; ") : null;
  }
  if (!value || typeof value !== "object") return null;

  const detail = value as Record<string, unknown>;
  const message = readableError(detail.message) || readableError(detail.msg);
  const location = Array.isArray(detail.loc)
    ? detail.loc.filter((part): part is string | number => typeof part === "string" || typeof part === "number").join(".")
    : "";
  if (message) return location ? `${location}: ${message}` : message;
  return readableError(detail.detail) || readableError(detail.error);
}

function getApiErrorMessage(payload: unknown): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const message = readableError((payload as { detail: unknown }).detail);
    if (message) return message;
  }
  return "The assistant could not process your request. Please try again.";
}

const suggestions = [
  "What does a critical vulnerability mean?",
  "How do I investigate a threat detection?",
  "How should I interpret the risk score?",
];

export default function NexusAIAssistant({ activeModule }: { activeModule: string }) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [mode, setMode] = useState<"ai" | "knowledge" | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const speechUtteranceRef = useRef<SpeechSynthesisUtterance | null>(null);
  const [speakingMessageIndex, setSpeakingMessageIndex] = useState<number | null>(null);
  const [speechPaused, setSpeechPaused] = useState(false);
  const speechSupported = typeof window !== "undefined" && "speechSynthesis" in window;

  useEffect(() => {
    listRef.current?.scrollTo({ top: listRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, loading, open]);

  // Keep the composer ready for the next message, including while a reply is loading.
  useEffect(() => {
    if (open) inputRef.current?.focus();
  }, [loading, open]);

  function stopSpeech() {
    if (speechSupported) window.speechSynthesis.cancel();
    speechUtteranceRef.current = null;
    setSpeakingMessageIndex(null);
    setSpeechPaused(false);
  }

  function speakMessage(index: number, content: string) {
    if (!speechSupported) return;
    if (speakingMessageIndex === index && speechPaused) {
      window.speechSynthesis.resume();
      setSpeechPaused(false);
      return;
    }
    if (speakingMessageIndex === index && window.speechSynthesis.speaking) {
      window.speechSynthesis.pause();
      setSpeechPaused(true);
      return;
    }

    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(content);
    const spanishVoice = window.speechSynthesis.getVoices().find(voice => voice.lang.toLowerCase().startsWith("es-do"))
      || window.speechSynthesis.getVoices().find(voice => voice.lang.toLowerCase().startsWith("es"));
    utterance.lang = spanishVoice?.lang || "es-ES";
    if (spanishVoice) utterance.voice = spanishVoice;
    utterance.onend = () => {
      if (speechUtteranceRef.current !== utterance) return;
      speechUtteranceRef.current = null;
      setSpeakingMessageIndex(null);
      setSpeechPaused(false);
    };
    utterance.onerror = () => {
      if (speechUtteranceRef.current !== utterance) return;
      speechUtteranceRef.current = null;
      setSpeakingMessageIndex(null);
      setSpeechPaused(false);
    };
    speechUtteranceRef.current = utterance;
    setSpeakingMessageIndex(index);
    setSpeechPaused(false);
    window.speechSynthesis.speak(utterance);
  }

  useEffect(() => {
    if (!open) stopSpeech();
    return () => {
      if (typeof window !== "undefined" && "speechSynthesis" in window) window.speechSynthesis.cancel();
    };
  }, [open]);

  async function sendMessage(event?: FormEvent, suggested?: string) {
    event?.preventDefault();
    const text = (suggested ?? input).trim();
    if (!text || loading) return;
    // Always serialize history as a plain array of validated message objects.
    const history: ChatMessage[] = Array.isArray(messages)
      ? messages.slice(-12).map(({ role, content }) => ({
          role,
          content: String(content).slice(-2000),
        }))
      : [];
    const nextMessages: ChatMessage[] = [...messages, { role: "user", content: text }];
    setMessages(nextMessages);
    setInput("");
    setError("");
    setLoading(true);
    try {
      const response = await apiFetch(
        `${import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com"}/api/v1/ai-assistant/chat`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: text, history, module: activeModule }),
        },
      );
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(getApiErrorMessage(payload));
      if (!payload || typeof payload !== "object" || typeof (payload as { answer?: unknown }).answer !== "string" || !(payload as { answer: string }).answer.trim()) {
        throw new Error("NEXUS AI returned an unexpected response format. Please try again.");
      }
      const result = payload as ChatResponse;
      if (result.mode === "ai" || result.mode === "knowledge") setMode(result.mode);
      setMessages(current => [...current, { role: "assistant", content: result.answer.trim() }]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to reach NEXUS AI Assistant.");
    } finally {
      setLoading(false);
    }
  }

  return createPortal((
    <div className="nexus-ai-root">
      {open && (
        <section className="nexus-ai-panel" role="dialog" aria-label="NEXUS AI Assistant">
          <header className="nexus-ai-header">
            <div className="nexus-ai-avatar"><Bot size={20} /></div>
            <div className="nexus-ai-heading">
              <strong>NEXUS AI Assistant</strong>
              <span><i /> {mode === "ai" ? "AI provider connected" : mode === "knowledge" ? "Documentation fallback" : "Ready to help"}</span>
            </div>
            <button type="button" className="nexus-ai-icon-button" onClick={() => setOpen(false)} aria-label="Minimize assistant"><ChevronDown size={19} /></button>
            <button type="button" className="nexus-ai-icon-button" onClick={() => setOpen(false)} aria-label="Close assistant"><X size={18} /></button>
          </header>

          <div className="nexus-ai-context"><ShieldCheck size={13} /> SECURE SESSION <span>·</span> {activeModule.toUpperCase()}</div>

          <div className="nexus-ai-messages" ref={listRef} aria-live="polite">
            {messages.length === 0 && (
              <div className="nexus-ai-welcome">
                <div className="nexus-ai-welcome-icon"><Sparkles size={19} /></div>
                <h3>Hello! I'm your NEXUS AI Assistant.</h3>
                <p>I can explain NEXUS modules, help interpret security findings, and guide you through common workflows.</p>
                <span className="nexus-ai-section-label">SUGGESTED QUESTIONS</span>
                {suggestions.map(item => (
                  <button key={item} type="button" className="nexus-ai-suggestion" onClick={() => void sendMessage(undefined, item)}>{item}</button>
                ))}
              </div>
            )}
            {messages.map((message, index) => (
              <div key={index} className={`nexus-ai-message ${message.role}`}>
                {message.role === "assistant" && <span className="nexus-ai-message-avatar"><Bot size={14} /></span>}
                <div className="nexus-ai-message-content">
                  <p>{message.content}</p>
                  {message.role === "assistant" && speechSupported && (
                    <div className="nexus-ai-speech-controls" aria-label="Voice playback controls">
                      <button type="button" onClick={() => speakMessage(index, message.content)} aria-label={speakingMessageIndex === index ? (speechPaused ? "Resume response" : "Pause response") : "Listen to response"} title={speakingMessageIndex === index ? (speechPaused ? "Resume" : "Pause") : "Listen"}>
                        {speakingMessageIndex === index ? (speechPaused ? <Play size={13} /> : <Pause size={13} />) : <Volume2 size={13} />}
                        <span>{speakingMessageIndex === index ? (speechPaused ? "Resume" : "Pause") : "Listen"}</span>
                      </button>
                      {speakingMessageIndex === index && (
                        <button type="button" onClick={stopSpeech} aria-label="Stop voice playback" title="Stop"><Square size={12} /><span>Stop</span></button>
                      )}
                    </div>
                  )}
                </div>
              </div>
            ))}
            {loading && <div className="nexus-ai-typing"><span /><span /><span /> <small>Thinking...</small></div>}
            {error && <div className="nexus-ai-error" role="alert">{error}</div>}
          </div>

          <form className="nexus-ai-composer" onSubmit={event => void sendMessage(event)}>
            <input ref={inputRef} value={input} onChange={event => setInput(event.target.value)} placeholder="Ask NEXUS anything..." aria-label="Message NEXUS AI Assistant" maxLength={2000} />
            <button type="submit" disabled={!input.trim() || loading} aria-label="Send message"><Send size={17} /></button>
          </form>
          <div className="nexus-ai-disclaimer">Answers use NEXUS documentation. Live data is not connected. Voice playback uses your browser and does not send audio to another service. Never share passwords or secrets; configured AI providers receive submitted messages.</div>
        </section>
      )}
      <button type="button" className={`nexus-ai-launcher ${open ? "active" : ""}`} onClick={() => setOpen(value => !value)} aria-label={open ? "Hide NEXUS AI Assistant" : "Open NEXUS AI Assistant"}>
        {open ? (
          <X size={22} />
        ) : (
          <span className="nexus-ai-robot" aria-hidden="true">
            <span className="nexus-ai-robot-antenna" />
            <span className="nexus-ai-robot-ear left" />
            <span className="nexus-ai-robot-ear right" />
            <span className="nexus-ai-robot-face">
              <span className="nexus-ai-robot-eyes"><i /><i /></span>
              <span className="nexus-ai-robot-smile" />
            </span>
          </span>
        )}
        {!open && <span className="nexus-ai-launcher-pulse" />}
      </button>
      {!open && <span className="nexus-ai-robot-shadow" aria-hidden="true" />}
    </div>
  ), document.body);
}
