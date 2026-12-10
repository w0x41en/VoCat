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
