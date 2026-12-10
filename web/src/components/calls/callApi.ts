import { api } from "../../api";
import type { DeviceListItem } from "../../types";

export interface VoWiFiCall {
  id: string;
  number: string;
  direction: "incoming" | "outgoing" | string;
  state: "dialing" | "ringing" | "active" | "ended" | "failed" | string;
  startedAt?: string;
  answeredAt?: string;
  endedAt?: string;
  sipCode?: number;
  reason?: string;
  mediaReady?: boolean;
  codec?: string;
}

export interface CallsResponse {
  deviceId: string;
  transport: "vowifi" | "cellular" | string;
  calls: VoWiFiCall[];
}

function qs(value: string) {
  return encodeURIComponent(value);
}

export function listCallDevices(): Promise<DeviceListItem[]> {
  return api<{ devices?: DeviceListItem[] }>("/devices").then((result) =>
    (result.devices || []).filter((device) => device.running),
  );
}

export function getCalls(deviceId: string): Promise<CallsResponse> {
  return api<CallsResponse>(`/devices/${qs(deviceId)}/calls`);
}

export function dialCall(deviceId: string, number: string): Promise<{ call?: VoWiFiCall; callId?: string }> {
  return api(`/devices/${qs(deviceId)}/calls/dial`, { method: "POST", body: { number } });
}

export function answerCall(deviceId: string, callId?: string): Promise<unknown> {
  return api(`/devices/${qs(deviceId)}/calls/answer`, { method: "POST", body: { callId } });
}

export function hangupCall(deviceId: string, callId?: string): Promise<unknown> {
  return api(`/devices/${qs(deviceId)}/calls/hangup`, { method: "POST", body: { callId } });
}

export function sendDtmf(deviceId: string, callId: string, digits: string): Promise<unknown> {
  return api(`/devices/${qs(deviceId)}/calls/dtmf`, { method: "POST", body: { callId, digits } });
}

export function callMediaUrl(deviceId: string, callId: string) {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/api/devices/${qs(deviceId)}/calls/media?call_id=${qs(callId)}`;
}

export interface CallSettings {
  autoAnswer: boolean;
  recordingEnabled: boolean;
  reconnectRequested?: number;
}

export interface CallRecording {
  file: string;
  kind: "mix" | "stems" | "legacy" | string;
  size: number;
  modifiedAt: string;
  url: string;
}

export function getCallSettings(): Promise<CallSettings> {
  return api<CallSettings>("/settings/calls");
}

export function updateCallSettings(settings: Partial<CallSettings>): Promise<CallSettings> {
  return api<CallSettings>("/settings/calls", {
    method: "PUT",
    body: { autoAnswer: settings.autoAnswer, recordingEnabled: settings.recordingEnabled },
  });
}

export function listCallRecordings(deviceId: string): Promise<CallRecording[]> {
  return api<{ recordings?: CallRecording[] }>(`/devices/${qs(deviceId)}/calls/recordings`).then(
    (result) => result.recordings || [],
  );
}

export function deleteCallRecording(deviceId: string, file?: string): Promise<{ deleted?: number }> {
  return api(`/devices/${qs(deviceId)}/calls/recordings${file ? `/${qs(file)}` : ""}`, { method: "DELETE" });
}

export function callRecordingUrl(deviceId: string, file: string, download = false) {
  return `/api/devices/${qs(deviceId)}/calls/recordings/${qs(file)}${download ? "?download=1" : ""}`;
}
