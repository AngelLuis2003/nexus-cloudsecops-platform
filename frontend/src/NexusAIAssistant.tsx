import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { FormEvent, ReactNode } from "react";
import { Bot, ChevronDown, Mic, MicOff, Pause, Play, Send, ShieldCheck, Sparkles, Square, Volume2, X } from "lucide-react";
import { apiFetch } from "./api";
import "./NexusAIAssistant.css";

type ChatMessage = { role: "user" | "assistant"; content: string };
type ChatResponse = { answer: string; mode: "ai" | "knowledge"; sources: string[] };

type SpeechRecognitionAlternativeLike = { transcript: string };
type SpeechRecognitionResultLike = { isFinal: boolean; [index: number]: SpeechRecognitionAlternativeLike };
type SpeechRecognitionEventLike = { resultIndex: number; results: ArrayLike<SpeechRecognitionResultLike> };
type SpeechRecognitionLike = {
  lang: string;
  continuous: boolean;
  interimResults: boolean;
  onresult: ((event: SpeechRecognitionEventLike) => void) | null;
  onerror: ((event: { error: string }) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
};
type SpeechWindow = Window & {
  SpeechRecognition?: new () => SpeechRecognitionLike;
  webkitSpeechRecognition?: new () => SpeechRecognitionLike;
};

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

function renderInlineMarkdown(text: string): ReactNode {
  const tokenPattern = /(\*\*[^*]+\*\*|__[^_]+__|`[^`]+`|\*[^*]+\*|_[^_]+_)/g;
  return text.split(tokenPattern).map((part, index) => {
    if ((part.startsWith("**") && part.endsWith("**")) || (part.startsWith("__") && part.endsWith("__"))) {
      return <strong key={index}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return <code key={index}>{part.slice(1, -1)}</code>;
    }
    if ((part.startsWith("*") && part.endsWith("*")) || (part.startsWith("_") && part.endsWith("_"))) {
      return <em key={index}>{part.slice(1, -1)}</em>;
    }
    return part;
  });
}

function renderAssistantMessage(content: string): ReactNode {
  return content.split(/\r?\n/).map((line, index) => {
    const trimmed = line.trim();
    if (!trimmed) return <div key={index} className="nexus-ai-message-spacer" />;
    const heading = trimmed.match(/^#{1,6}\s+(.+)$/);
    if (heading) return <h4 key={index}>{renderInlineMarkdown(heading[1])}</h4>;
    const bullet = trimmed.match(/^[-*+]\s+(.+)$/);
    if (bullet) return <div key={index} className="nexus-ai-message-list-item"><span aria-hidden="true">•</span><span>{renderInlineMarkdown(bullet[1])}</span></div>;
    const numbered = trimmed.match(/^\d+[.)]\s+(.+)$/);
    if (numbered) return <div key={index} className="nexus-ai-message-list-item"><span>{trimmed.match(/^\d+/)?.[0]}.</span><span>{renderInlineMarkdown(numbered[1])}</span></div>;
    if (/^[-*_]{3,}$/.test(trimmed)) return <hr key={index} />;
    const quote = trimmed.match(/^>\s?(.+)$/);
    if (quote) return <blockquote key={index}>{renderInlineMarkdown(quote[1])}</blockquote>;
    return <p key={index}>{renderInlineMarkdown(trimmed)}</p>;
  });
}

function toSpeechText(markdown: string): string {
  return markdown
    .replace(/```[\w-]*\n?/g, "")
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/^\s{0,3}#{1,6}\s+/gm, "")
    .replace(/^\s*>\s?/gm, "")
    .replace(/^\s*[-*+]\s+/gm, "")
    .replace(/^\s*\d+[.)]\s+/gm, "")
    .replace(/^\s*[-*_]{3,}\s*$/gm, "")
    .replace(/\*\*(.*?)\*\*/gs, "$1")
    .replace(/__(.*?)__/gs, "$1")
    .replace(/\*(.*?)\*/gs, "$1")
    .replace(/_(.*?)_/gs, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/<[^>]+>/g, "")
    .replace(/\|/g, " ")
    // Directional arrows are visual separators, not words to be spoken.
    .replace(/(?:<->|<=>|->|=>|<-|<=|→|←|↔|↗|↘|↙|↖|⇒|⇐|⇔|➜|➝|➞|➤|➡|⬅|⟶|⟵)/g, " ")
    .replace(/[\u2190-\u21FF\u27F0-\u27FF\u2900-\u297F\u2B00-\u2BFF]/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function getApiErrorMessage(payload: unknown): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const message = readableError((payload as { detail: unknown }).detail);
    if (message) return message;
  }
  return "The assistant could not process your request. Please try again.";
}

const SPANISH_SPEECH_WORDS = new Set(["el", "la", "los", "las", "un", "una", "que", "de", "del", "en", "con", "por", "para", "como", "qué", "cómo", "es", "son", "está", "están", "puede", "pueden", "debes", "debe", "también", "seguridad", "amenaza", "activo", "vulnerabilidad", "riesgo", "incidente", "respuesta", "resumen", "pasos", "importante", "conclusión", "recomendaciones", "nota", "advertencia"]);
const ENGLISH_SPEECH_WORDS = new Set(["the", "a", "an", "and", "or", "but", "to", "of", "in", "on", "for", "with", "is", "are", "was", "were", "this", "that", "you", "your", "can", "should", "what", "how", "security", "threat", "asset", "vulnerability", "risk", "incident", "response", "overview", "summary", "key", "takeaways", "steps", "important", "conclusion", "recommendations", "note", "warning", "next", "actions", "results", "requirements", "benefits", "limitations"]);

function detectSpeechLanguage(text: string): "en" | "es" {
  const words = text.toLowerCase().match(/[a-záéíóúüñ]+/g) || [];
  let spanishScore = 0;
  let englishScore = 0;
  for (const word of words) {
    if (SPANISH_SPEECH_WORDS.has(word)) spanishScore += 1;
    if (ENGLISH_SPEECH_WORDS.has(word)) englishScore += 1;
  }
  if (/[áéíóúüñ¿¡]/i.test(text)) spanishScore += 2;
  return spanishScore > englishScore ? "es" : "en";
}

function selectSpeechVoice(language: "en" | "es", voices: SpeechSynthesisVoice[]): SpeechSynthesisVoice | undefined {
  const preferred = language === "en" ? ["en-us", "en-gb", "en"] : ["es-do", "es-mx", "es-es", "es"];
  for (const locale of preferred) {
    const voice = voices.find(item => item.lang.toLowerCase() === locale);
    if (voice) return voice;
  }
  return voices.find(item => item.lang.toLowerCase().startsWith(language));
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
  const speechAudioRef = useRef<HTMLAudioElement | null>(null);
  const speechAudioUrlRef = useRef<string | null>(null);
  const speechAbortRef = useRef<AbortController | null>(null);
  const [speakingMessageIndex, setSpeakingMessageIndex] = useState<number | null>(null);
  const [speechPaused, setSpeechPaused] = useState(false);
  const [speechLoadingMessageIndex, setSpeechLoadingMessageIndex] = useState<number | null>(null);
  const [listening, setListening] = useState(false);
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const speechSupported = typeof window !== "undefined" && typeof Audio !== "undefined";
  const microphoneSupported = typeof window !== "undefined" && Boolean(
    (window as SpeechWindow).SpeechRecognition || (window as SpeechWindow).webkitSpeechRecognition,
  );

  useEffect(() => {
    listRef.current?.scrollTo({ top: listRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, loading, open]);

  // Keep the composer ready for the next message, including while a reply is loading.
  useEffect(() => {
    if (open) inputRef.current?.focus();
  }, [loading, open]);

  function stopSpeech() {
    speechAbortRef.current?.abort();
    speechAbortRef.current = null;
    if (speechAudioRef.current) {
      speechAudioRef.current.pause();
      speechAudioRef.current.removeAttribute("src");
      speechAudioRef.current.load();
      speechAudioRef.current = null;
    }
    if (speechAudioUrlRef.current) URL.revokeObjectURL(speechAudioUrlRef.current);
    speechAudioUrlRef.current = null;
    setSpeakingMessageIndex(null);
    setSpeechPaused(false);
    setSpeechLoadingMessageIndex(null);
  }

  async function speakMessage(index: number, content: string) {
    if (!speechSupported) return;
    if (speakingMessageIndex === index && speechPaused && speechAudioRef.current) {
      await speechAudioRef.current.play();
      setSpeechPaused(false);
      return;
    }
    if (speakingMessageIndex === index && speechAudioRef.current && !speechAudioRef.current.paused) {
      speechAudioRef.current.pause();
      setSpeechPaused(true);
      return;
    }

    stopSpeech();
    const speechText = toSpeechText(content);
    if (!speechText) return;
    const controller = new AbortController();
    speechAbortRef.current = controller;
    setSpeechLoadingMessageIndex(index);
    setError("");
    try {
      const response = await apiFetch(
        (import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com") + "/api/v1/ai-assistant/speech",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: speechText.slice(0, 10000) }),
          signal: controller.signal,
        },
      );
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(getApiErrorMessage(payload));
      }
      const audioBlob = await response.blob();
      if (controller.signal.aborted) return;
      const audioUrl = URL.createObjectURL(audioBlob);
      speechAudioUrlRef.current = audioUrl;
      const audio = new Audio(audioUrl);
      speechAudioRef.current = audio;
      audio.onended = () => stopSpeech();
      audio.onerror = () => {
        setError("NEXUS could not play the generated voice audio. Please try again.");
        stopSpeech();
      };
      setSpeakingMessageIndex(index);
      setSpeechLoadingMessageIndex(null);
      await audio.play();
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === "AbortError") return;
      setError(cause instanceof Error ? cause.message : "Unable to generate multilingual voice audio.");
      stopSpeech();
    } finally {
      if (speechAbortRef.current === controller) speechAbortRef.current = null;
      setSpeechLoadingMessageIndex(current => current === index ? null : current);
    }
  }

  function stopListening() {
    recognitionRef.current?.stop();
    recognitionRef.current = null;
    setListening(false);
  }

  function startListening() {
    if (!microphoneSupported) {
      setError("Voice input is not supported by this browser. Please use the latest Chrome or Edge, or type your message.");
      return;
    }
    if (loading) return;
    setError("");
    const SpeechRecognitionApi = (window as SpeechWindow).SpeechRecognition
      || (window as SpeechWindow).webkitSpeechRecognition;
    if (!SpeechRecognitionApi) return;

    const recognition = new SpeechRecognitionApi();
    recognition.lang = "es-DO";
    recognition.continuous = false;
    recognition.interimResults = false;
    recognition.onresult = event => {
      const transcript = Array.from(event.results)
        .slice(event.resultIndex)
        .filter(result => result.isFinal)
        .map(result => result[0]?.transcript || "")
        .join(" ")
        .trim();
      if (transcript) void sendMessage(undefined, transcript);
    };
    recognition.onerror = event => {
      const messages: Record<string, string> = {
        "not-allowed": "Microphone permission was denied. Allow microphone access in your browser and try again.",
        "no-speech": "No speech was detected. Please try speaking again.",
        "audio-capture": "No microphone was found. Check your microphone connection.",
        "network": "The browser speech service is unavailable. Please try again or type your message.",
      };
      setError(messages[event.error] || "Voice recognition could not start. Please try again.");
      setListening(false);
      recognitionRef.current = null;
    };
    recognition.onend = () => {
      setListening(false);
      if (recognitionRef.current === recognition) recognitionRef.current = null;
    };
    recognitionRef.current = recognition;
    setListening(true);
    try {
      recognition.start();
    } catch {
      recognitionRef.current = null;
      setListening(false);
      setError("The microphone could not be started. Please try again.");
    }
  }

  useEffect(() => {
    if (!open) {
      stopSpeech();
      stopListening();
    }
    return () => {
      speechAbortRef.current?.abort();
      speechAudioRef.current?.pause();
      if (speechAudioUrlRef.current) URL.revokeObjectURL(speechAudioUrlRef.current);
      recognitionRef.current?.stop();
      recognitionRef.current = null;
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
                  {message.role === "assistant" ? (
                    <div className="nexus-ai-rendered-message">{renderAssistantMessage(message.content)}</div>
                  ) : (
                    <p>{message.content}</p>
                  )}
                  {message.role === "assistant" && speechSupported && (
                    <div className="nexus-ai-speech-controls" aria-label="Voice playback controls">
                      <button type="button" onClick={() => void speakMessage(index, message.content)} disabled={speechLoadingMessageIndex === index} aria-label={speechLoadingMessageIndex === index ? "Generating voice" : speakingMessageIndex === index ? (speechPaused ? "Resume response" : "Pause response") : "Listen to response"} title={speechLoadingMessageIndex === index ? "Generating" : speakingMessageIndex === index ? (speechPaused ? "Resume" : "Pause") : "Listen"}>
                        {speechLoadingMessageIndex === index ? <Volume2 size={13} /> : speakingMessageIndex === index ? (speechPaused ? <Play size={13} /> : <Pause size={13} />) : <Volume2 size={13} />}
                        <span>{speechLoadingMessageIndex === index ? "Generating..." : speakingMessageIndex === index ? (speechPaused ? "Resume" : "Pause") : "Listen"}</span>
                      </button>
                      {(speakingMessageIndex === index || speechLoadingMessageIndex === index) && (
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
            <input ref={inputRef} value={input} onChange={event => setInput(event.target.value)} placeholder={listening ? "Listening... speak now" : "Ask NEXUS anything..."} aria-label="Message NEXUS AI Assistant" maxLength={2000} />
            {microphoneSupported && (
              <button
                type="button"
                className={`nexus-ai-mic-button ${listening ? "listening" : ""}`}
                onClick={() => listening ? stopListening() : startListening()}
                disabled={loading}
                aria-label={listening ? "Stop microphone recording" : "Speak to NEXUS AI"}
                title={listening ? "Stop listening" : "Speak"}
              >
                {listening ? <MicOff size={17} /> : <Mic size={17} />}
              </button>
            )}
            <button type="submit" disabled={!input.trim() || loading} aria-label="Send message"><Send size={17} /></button>
          </form>
          <div className="nexus-ai-disclaimer">Answers use NEXUS documentation. Live data is not connected. Voice input uses your browser's speech recognition and requires microphone permission. Voice replies are played through your browser. Never share passwords or secrets; configured AI providers receive submitted messages.</div>
        </section>
      )}
      <button type="button" className={`nexus-ai-launcher ${open ? "active" : ""}`} onClick={() => setOpen(value => !value)} aria-label={open ? "Hide NEXUS AI Assistant" : "Open NEXUS AI Assistant"}>
        {open ? (
          <X size={16} />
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
