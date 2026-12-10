import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  CallRegular,
  DeleteRegular,
  MicRegular,
  MicOffRegular,
  Speaker2Regular,
  Wifi1Regular,
} from "@fluentui/react-icons";
import { ApiError, apiMessage } from "../api";
import { Button, Input, PageHeader, Select, Spinner, message } from "../components/ui";
import { usePolling } from "../lib/usePolling";
import { useI18n } from "../lib/i18n";
import type { DeviceListItem } from "../types";
import {
  answerCall,
  callMediaUrl,
  dialCall,
  getCalls,
  hangupCall,
  listCallDevices,
  sendDtmf,
  type VoWiFiCall,
} from "../components/calls/callApi";
import { CallRecordingsPanel } from "../components/calls/CallRecordingsPanel";

const KEYS = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "*", "0", "#"];

function callLabel(call: VoWiFiCall) {
  if (call.state === "active") return "通话中";
  if (call.state === "dialing") return "正在拨号";
  if (call.state === "ringing") return call.direction === "incoming" ? "来电" : "等待接通";
  if (call.state === "failed") return call.reason || "通话失败";
  return "已结束";
}

function formatDuration(startedAt?: string) {
  if (!startedAt) return "00:00";
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(startedAt).getTime()) / 1000));
  return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}

/** Browser control surface for the modem's carrier-provisioned VoWiFi call. */
export default function CallsPage() {
  const { t } = useI18n();
  const [params, setParams] = useSearchParams();
  const [devices, setDevices] = useState<DeviceListItem[]>([]);
  const [deviceId, setDeviceId] = useState(() => params.get("device") || "");
  const [number, setNumber] = useState("");
  const [calls, setCalls] = useState<VoWiFiCall[]>([]);
  const [transport, setTransport] = useState("");
  const [loading, setLoading] = useState(true);
  const [dialing, setDialing] = useState(false);
  const [micEnabled, setMicEnabled] = useState(false);
  const [speakerEnabled, setSpeakerEnabled] = useState(true);
  const [error, setError] = useState("");
  const [dtmfSent, setDtmfSent] = useState("");
  const dtmfQueueRef = useRef<Promise<unknown>>(Promise.resolve());
  const wsRef = useRef<WebSocket | null>(null);
  const audioContextRef = useRef<AudioContext | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const sourceRef = useRef<MediaStreamAudioSourceNode | null>(null);
  const processorRef = useRef<ScriptProcessorNode | null>(null);
  const inputMonitorRef = useRef<GainNode | null>(null);
  const outputGainRef = useRef<GainNode | null>(null);
  const outputNextTimeRef = useRef(0);
  const speakerEnabledRef = useRef(speakerEnabled);

  const selectedDevice = devices.find((device) => device.id === deviceId);
  const activeCall = useMemo(
    () => calls.find((call) => !["ended", "failed"].includes(call.state)) || calls[calls.length - 1],
    [calls],
  );
  const isReady = !!selectedDevice?.vowifiActive && !!selectedDevice.vowifiRuntime?.imsReady;

  useEffect(() => { setDtmfSent(""); }, [activeCall?.id]);

  useEffect(() => {
    speakerEnabledRef.current = speakerEnabled;
    if (outputGainRef.current) outputGainRef.current.gain.value = speakerEnabled ? 1 : 0;
  }, [speakerEnabled]);

  const refresh = useCallback(async () => {
    if (!deviceId) return;
    try {
      const result = await getCalls(deviceId);
      setCalls(result.calls || []);
      setTransport(result.transport || "");
      setError("");
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return;
      setError(apiMessage(err));
    }
  }, [deviceId]);

  useEffect(() => {
    let mounted = true;
    listCallDevices()
      .then((items) => {
        if (!mounted) return;
        setDevices(items);
        if ((!deviceId || !items.some((item) => item.id === deviceId)) && items[0]) setDeviceId(items[0].id);
      })
      .catch((err) => mounted && setError(apiMessage(err)))
      .finally(() => mounted && setLoading(false));
    return () => { mounted = false; };
  }, []);

  useEffect(() => {
    if (deviceId) setParams((previous) => { const next = new URLSearchParams(previous); next.set("device", deviceId); return next; }, { replace: true });
  }, [deviceId, setParams]);

  usePolling(refresh, 1500, !!deviceId);

  useEffect(() => {
    return () => {
      wsRef.current?.close();
      processorRef.current?.disconnect();
      inputMonitorRef.current?.disconnect();
      sourceRef.current?.disconnect();
      mediaStreamRef.current?.getTracks().forEach((track) => track.stop());
      void audioContextRef.current?.close();
    };
  }, []);

  const stopAudio = useCallback(() => {
    wsRef.current?.close();
    wsRef.current = null;
    processorRef.current?.disconnect();
    inputMonitorRef.current?.disconnect();
    sourceRef.current?.disconnect();
    processorRef.current = null;
    sourceRef.current = null;
    inputMonitorRef.current = null;
    mediaStreamRef.current?.getTracks().forEach((track) => track.stop());
    mediaStreamRef.current = null;
    setMicEnabled(false);
    outputNextTimeRef.current = 0;
  }, []);

  const startAudio = useCallback(async (call: VoWiFiCall) => {
    if (!deviceId || !call.id || !call.mediaReady) return;
    try {
      const context = audioContextRef.current || new AudioContext();
      audioContextRef.current = context;
      await context.resume();
      const socket = new WebSocket(callMediaUrl(deviceId, call.id));
      socket.binaryType = "arraybuffer";
      socket.onmessage = (event) => {
        const samples = new Int16Array(event.data);
        const converted = new Float32Array(samples.length);
        for (let i = 0; i < samples.length; i += 1) converted[i] = samples[i] / 32768;
        if (!outputGainRef.current) outputGainRef.current = context.createGain();
        if (speakerEnabledRef.current && outputGainRef.current) {
          const source = context.createBufferSource();
          const buffer = context.createBuffer(1, converted.length, 8000);
          buffer.copyToChannel(converted, 0);
          source.buffer = buffer;
          source.connect(outputGainRef.current).connect(context.destination);
          const startAt = Math.max(context.currentTime, outputNextTimeRef.current);
          source.start(startAt);
          outputNextTimeRef.current = startAt + buffer.duration;
        }
      };
      socket.onerror = () => setError("浏览器音频连接失败，仍可使用拨号/挂断控制");
      wsRef.current = socket;
      if (micEnabled || !navigator.mediaDevices?.getUserMedia) return;
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      mediaStreamRef.current = stream;
      const source = context.createMediaStreamSource(stream);
      const processor = context.createScriptProcessor(4096, 1, 1);
      processor.onaudioprocess = (event) => {
        if (socket.readyState !== WebSocket.OPEN) return;
        const input = event.inputBuffer.getChannelData(0);
        const out = new Int16Array(Math.floor(input.length * 8000 / context.sampleRate));
        for (let i = 0; i < out.length; i += 1) {
          const sample = input[Math.min(input.length - 1, Math.floor(i * context.sampleRate / 8000))];
          out[i] = Math.max(-1, Math.min(1, sample)) * 32767;
        }
        socket.send(out.buffer);
      };
      source.connect(processor);
      const inputMonitor = context.createGain();
      inputMonitor.gain.value = 0;
      processor.connect(inputMonitor).connect(context.destination);
      sourceRef.current = source;
      processorRef.current = processor;
      inputMonitorRef.current = inputMonitor;
      setMicEnabled(true);
    } catch (err) {
      setError(apiMessage(err));
    }
  }, [deviceId, micEnabled, speakerEnabled]);

  useEffect(() => {
    if (activeCall?.state === "active" && activeCall.mediaReady && !wsRef.current) void startAudio(activeCall);
    if (!activeCall || ["ended", "failed"].includes(activeCall.state)) stopAudio();
  }, [activeCall, startAudio, stopAudio]);

  async function action(run: () => Promise<unknown>, success?: string) {
    try { await run(); if (success) message.success(success); await refresh(); }
    catch (err) { message.error(apiMessage(err)); }
  }

  async function dial() {
    if (!deviceId || !number.trim()) return;
    setDialing(true);
    try { await dialCall(deviceId, number.trim()); setNumber(""); await refresh(); }
    catch (err) { message.error(apiMessage(err)); }
    finally { setDialing(false); }
  }

  // During an active call the keypad sends RFC 4733 DTMF instead of editing
  // the number, e.g. for IVR menus.
  function appendKey(key: string) {
    if (deviceId && activeCall?.state === "active") {
      setDtmfSent((value) => `${value}${key}`.slice(-16));
      const callId = activeCall.id;
      // Queue the key presses so they reach the call in the order pressed.
      dtmfQueueRef.current = dtmfQueueRef.current
        .then(() => sendDtmf(deviceId, callId, key))
        .catch((err) => message.error(apiMessage(err)));
      return;
    }
    setNumber((value) => `${value}${key}`.slice(0, 32));
  }

  if (loading) return <div className="flex h-full items-center justify-center"><Spinner /></div>;

  return (
    <div className="max-w-5xl">
      <PageHeader
        title={t("Wi‑Fi Calling")}
        subtitle={t("通过已注册的运营商 VoWiFi IMS 链路拨打和接听电话")}
        actions={<div className="flex items-center gap-2 text-xs text-gray-500"><Wifi1Regular />{transport === "vowifi" ? t("VoWiFi 已接管") : t("等待 VoWiFi 注册")}</div>}
      />
      {error && <div className="mb-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-400/20 dark:bg-red-400/10 dark:text-red-200">{error}</div>}
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_280px]">
        <section className="ui-surface overflow-hidden rounded-2xl">
          <div className="border-b border-gray-100 px-5 py-4 dark:border-white/10">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
              <label className="block min-w-0 flex-1"><span className="mb-1 block text-xs font-semibold uppercase tracking-wider text-gray-400">{t("通话设备")}</span><Select value={deviceId} onChange={setDeviceId} options={devices.map((device) => ({ value: device.id, label: `${device.name || device.id} · ${device.modem?.phoneNumber || "未识别号码"}` }))} /></label>
              <div className="flex items-center gap-2 text-xs"><span className={`h-2 w-2 rounded-full ${isReady ? "bg-emerald-500" : "bg-amber-400"}`} />{isReady ? t("IMS 已就绪") : t("IMS 未就绪")}</div>
            </div>
          </div>
          <div className="grid gap-6 p-5 md:grid-cols-[220px_minmax(0,1fr)]">
            <div className="order-2 md:order-1">
              <div className="mb-3 flex items-baseline justify-between gap-2 text-xs font-semibold uppercase tracking-wider text-gray-400"><span>{activeCall?.state === "active" ? t("按键（DTMF）") : t("拨号盘")}</span>{activeCall?.state === "active" && dtmfSent && <span className="truncate font-mono normal-case tracking-normal text-gray-500">{dtmfSent}</span>}</div>
              <div className="grid grid-cols-3 gap-2">
                {KEYS.map((key) => <button key={key} type="button" onClick={() => appendKey(key)} className="flex h-12 items-center justify-center rounded-xl border border-gray-200 bg-white text-lg font-semibold text-gray-700 transition hover:border-sky-400 hover:bg-sky-50 dark:border-white/10 dark:bg-white/5 dark:text-gray-100 dark:hover:bg-sky-400/10">{key}</button>)}
              </div>
            </div>
            <div className="order-1 flex min-h-[360px] flex-col justify-between md:order-2">
              <div><div className="mb-2 text-xs font-semibold uppercase tracking-wider text-gray-400">{activeCall ? callLabel(activeCall) : t("输入号码开始通话")}</div><div className="flex items-center gap-2"><Input inputSize="large" value={number} onChange={(event) => setNumber(event.target.value.replace(/[^0-9*#+]/g, "").slice(0, 32))} placeholder="+86 138 0000 0000" onKeyDown={(event) => { if (event.key === "Enter") void dial(); }} /><button type="button" aria-label={t("清除号码")} onClick={() => setNumber("")} className="rounded-lg p-2 text-gray-400 hover:bg-black/5 dark:hover:bg-white/10"><DeleteRegular /></button></div></div>
              {activeCall && !["ended", "failed"].includes(activeCall.state) ? <div className="my-8 text-center"><div className="mx-auto mb-3 flex h-20 w-20 items-center justify-center rounded-full bg-sky-500/10 text-sky-500"><CallRegular className="h-9 w-9" /></div><div className="text-2xl font-semibold tracking-tight">{activeCall.number}</div><div className="mt-1 font-mono text-sm text-gray-400">{formatDuration(activeCall.startedAt)}</div><div className="mt-1 text-xs text-gray-400">{activeCall.codec || "IMS voice"}{activeCall.sipCode ? ` · SIP ${activeCall.sipCode}` : ""}</div></div> : <div className="my-8 flex flex-1 items-center justify-center text-center text-sm text-gray-400">{isReady ? t("语音会通过当前 VoWiFi IMS 链路承载") : t("请先在设备管理中开启并等待 VoWiFi IMS 就绪")}</div>}
              <div className="flex flex-wrap items-center justify-center gap-2"><Button variant="primary" size="large" className="min-w-32" loading={dialing} disabled={!isReady || !!activeCall && !["ended", "failed"].includes(activeCall.state)} icon={<CallRegular />} onClick={() => void dial()}>{t("拨打")}</Button>{activeCall && activeCall.state === "ringing" && <Button variant="success" size="large" icon={<CallRegular />} onClick={() => void action(() => answerCall(deviceId, activeCall.id), t("已接听"))}>{t("接听")}</Button>}{activeCall && !["ended", "failed"].includes(activeCall.state) && <Button variant="danger" size="large" icon={<CallRegular />} onClick={() => void action(() => hangupCall(deviceId, activeCall.id), t("已挂断"))}>{t("挂断")}</Button>}</div>
            </div>
          </div>
          {activeCall && activeCall.state === "active" && <div className="flex items-center justify-center gap-2 border-t border-gray-100 px-5 py-3 dark:border-white/10"><Button variant={micEnabled ? "primary" : "default"} icon={micEnabled ? <MicRegular /> : <MicOffRegular />} onClick={() => { if (micEnabled) stopAudio(); else void startAudio(activeCall); }}>{micEnabled ? t("麦克风已开启") : t("开启麦克风")}</Button><Button variant={speakerEnabled ? "primary" : "default"} icon={<Speaker2Regular />} onClick={() => setSpeakerEnabled((value) => !value)}>{speakerEnabled ? t("扬声器") : t("静音扬声器")}</Button></div>}
        </section>
        <aside className="ui-surface rounded-2xl p-5"><div className="mb-4 text-sm font-semibold">{t("当前线路")}</div><div className="space-y-3 text-sm"><div className="flex justify-between gap-3"><span className="text-gray-400">{t("设备")}</span><span className="truncate font-medium">{selectedDevice?.name || "—"}</span></div><div className="flex justify-between gap-3"><span className="text-gray-400">{t("号码")}</span><span className="font-mono">{selectedDevice?.vowifiRuntime?.localPhone || selectedDevice?.modem?.phoneNumber || "—"}</span></div><div className="flex justify-between gap-3"><span className="text-gray-400">{t("承载")}</span><span className="font-medium text-sky-500">{transport || "—"}</span></div><div className="flex justify-between gap-3"><span className="text-gray-400">{t("状态")}</span><span>{isReady ? t("可拨打") : t("不可用")}</span></div></div><div className="mt-6 rounded-xl bg-sky-50 p-3 text-xs leading-5 text-sky-800 dark:bg-sky-400/10 dark:text-sky-200">{t("网页端不能绕过运营商的 VoWiFi 开通和 IMS 注册；只有 IMS 已就绪时才会发起通话。紧急呼叫请使用运营商原生电话设备。")}</div></aside>
      </div>
      {deviceId && (
        <CallRecordingsPanel
          deviceId={deviceId}
          refreshKey={calls.filter((call) => ["ended", "failed"].includes(call.state)).length}
        />
      )}
    </div>
  );
}
