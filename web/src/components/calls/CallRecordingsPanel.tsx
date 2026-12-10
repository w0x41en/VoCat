import { useCallback, useEffect, useState } from "react";
import { ArrowDownloadRegular, DeleteRegular } from "@fluentui/react-icons";
import { apiMessage } from "../../api";
import { Button, Switch, Tag, confirmDialog, message } from "../ui";
import { formatBytes, formatDateTime } from "../../lib/utils";
import { tf, useI18n } from "../../lib/i18n";
import {
  callRecordingUrl,
  deleteCallRecording,
  getCallSettings,
  listCallRecordings,
  updateCallSettings,
  type CallRecording,
  type CallSettings,
} from "./callApi";

function kindLabel(kind: string, t: (value: string) => string) {
  if (kind === "mix") return t("混音");
  if (kind === "stems") return t("分轨（左对方 / 右本机）");
  return t("录音");
}

/**
 * Call preferences (auto-answer, server-side recording) and the recordings of
 * one device. Changing a preference reconnects VoWiFi so the IMS session
 * picks it up.
 */
export function CallRecordingsPanel({ deviceId, refreshKey }: { deviceId: string; refreshKey: number }) {
  const { t } = useI18n();
  const [settings, setSettings] = useState<CallSettings | null>(null);
  const [saving, setSaving] = useState<keyof CallSettings | null>(null);
  const [recordings, setRecordings] = useState<CallRecording[]>([]);

  const loadRecordings = useCallback(async () => {
    if (!deviceId) return;
    try {
      setRecordings(await listCallRecordings(deviceId));
    } catch {
      setRecordings([]);
    }
  }, [deviceId]);

  useEffect(() => {
    getCallSettings().then(setSettings).catch(() => setSettings({ autoAnswer: false, recordingEnabled: false }));
  }, []);
  useEffect(() => {
    void loadRecordings();
  }, [loadRecordings, refreshKey]);

  async function toggle(key: "autoAnswer" | "recordingEnabled", value: boolean) {
    setSaving(key);
    try {
      const next = await updateCallSettings({ [key]: value });
      setSettings(next);
      message.success(next.reconnectRequested ? t("已保存，VoWiFi 正在重连以生效") : t("已保存"));
    } catch (err) {
      message.error(apiMessage(err));
    } finally {
      setSaving(null);
    }
  }

  async function remove(file?: string) {
    const confirmed = await confirmDialog(
      file ? tf("删除录音 {file}？", { file }) : t("删除该设备的全部通话录音？"),
      t("删除录音"),
      { confirmVariant: "danger" },
    );
    if (!confirmed) return;
    try {
      await deleteCallRecording(deviceId, file);
      await loadRecordings();
    } catch (err) {
      message.error(apiMessage(err));
    }
  }

  return (
    <section className="ui-surface mt-5 rounded-2xl p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
        <div className="text-sm font-semibold">{t("通话录音")}</div>
        <div className="flex flex-wrap items-center gap-5 text-sm">
          <label className="flex items-center gap-2">
            <Switch
              checked={!!settings?.autoAnswer}
              loading={saving === "autoAnswer"}
              disabled={!settings}
              ariaLabel={t("自动接听")}
              onChange={(value) => void toggle("autoAnswer", value)}
            />
            {t("自动接听")}
          </label>
          <label className="flex items-center gap-2">
            <Switch
              checked={!!settings?.recordingEnabled}
              loading={saving === "recordingEnabled"}
              disabled={!settings}
              ariaLabel={t("自动录音")}
              onChange={(value) => void toggle("recordingEnabled", value)}
            />
            {t("自动录音")}
          </label>
          {recordings.length > 0 && (
            <Button size="small" variant="danger" icon={<DeleteRegular />} onClick={() => void remove()}>
              {t("清空")}
            </Button>
          )}
        </div>
      </div>
      {recordings.length === 0 ? (
        <div className="py-6 text-center text-sm text-gray-400">{t("暂无通话录音")}</div>
      ) : (
        <div className="space-y-2">
          {recordings.map((recording) => (
            <div
              key={recording.file}
              className="flex flex-col gap-2 rounded-xl border border-gray-200 p-3 dark:border-white/10 md:flex-row md:items-center"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 text-sm">
                  <Tag type="info">{kindLabel(recording.kind, t)}</Tag>
                  <span className="truncate font-mono text-xs">{recording.file}</span>
                </div>
                <div className="mt-1 text-xs text-gray-400">
                  {formatDateTime(recording.modifiedAt)} · {formatBytes(recording.size)}
                </div>
              </div>
              <audio controls preload="none" className="h-9 w-full md:w-64" src={callRecordingUrl(deviceId, recording.file)} />
              <div className="flex gap-1">
                <a
                  href={callRecordingUrl(deviceId, recording.file, true)}
                  download
                  aria-label={t("下载")}
                  className="rounded-lg p-2 text-gray-500 hover:bg-black/5 dark:hover:bg-white/10"
                >
                  <ArrowDownloadRegular />
                </a>
                <button
                  type="button"
                  aria-label={t("删除")}
                  onClick={() => void remove(recording.file)}
                  className="rounded-lg p-2 text-gray-500 hover:bg-black/5 dark:hover:bg-white/10"
                >
                  <DeleteRegular />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
