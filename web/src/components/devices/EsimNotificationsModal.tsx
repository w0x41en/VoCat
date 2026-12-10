import { ArrowDownloadRegular } from "@fluentui/react-icons";
import { Button, Modal, Tag } from "../ui";
import type { EsimNotification } from "./types";
import { tl, useI18n } from "../../lib/i18n";
import { formatDateTime } from "../../lib/utils";

function eventLabel(event?: string): string {
  switch (event) {
    case "install":
      return tl("安装");
    case "enable":
      return tl("启用");
    case "disable":
      return tl("禁用");
    case "delete":
      return tl("删除");
    case "":
      return tl("未知");
    default:
      return event || tl("未知");
  }
}

function MetaLine({ label, value }: { label: string; value?: string }) {
  if (!value) return null;
  return (
    <div className="w-full min-w-0 rounded-lg bg-gray-100 px-2 py-0.5 text-xs leading-[18px] text-gray-600 dark:bg-white/5 dark:text-gray-300">
      <span className="mr-1 text-gray-400 dark:text-gray-500">{label}</span>
      <span className="break-all">{value}</span>
    </div>
  );
}

export interface EsimNotificationsModalProps {
  open: boolean;
  loading: boolean;
  items: EsimNotification[];
  retryingSeq: number | null;
  exportUrl: string;
  onClose: () => void;
  onRetry: (item: EsimNotification) => void;
}

// Undelivered notifications first, oldest first; then the delivered record,
// newest first.
function byDeliveryThenSequence(a: EsimNotification, b: EsimNotification): number {
  if (!!a.delivered !== !!b.delivered) return a.delivered ? 1 : -1;
  return a.delivered ? b.sequenceNumber - a.sequenceNumber : a.sequenceNumber - b.sequenceNumber;
}

export function EsimNotificationsModal({ open, loading, items, retryingSeq, exportUrl, onClose, onRetry }: EsimNotificationsModalProps) {
  const { t } = useI18n();
  const sorted = [...items].sort(byDeliveryThenSequence);
  return (
    <Modal open={open} onClose={onClose} title={t("通知记录")} width="max-w-[min(500px,80vw)]" className="glass-modal">
      <div className="mb-3 flex items-center justify-between gap-3 text-xs text-gray-400">
        <span>{t("所有通知都会保存在本地，已送达的也可以再次发送")}</span>
        <a
          href={exportUrl}
          download
          className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-sky-600 hover:bg-sky-500/10 dark:text-sky-300"
        >
          <ArrowDownloadRegular />
          {t("导出")}
        </a>
      </div>
      {loading ? (
        <div className="py-10 text-center text-sm text-gray-400">{t("正在加载通知...")}</div>
      ) : items.length === 0 ? (
        <div className="py-10 text-center text-sm text-gray-400">{t("当前没有可展示的通知")}</div>
      ) : (
        <div className="max-h-[420px] space-y-2 overflow-auto pr-1">
          {sorted.map((item) => (
            <div
              key={`${item.aidHex || "default"}:${item.sequenceNumber}`}
              className="flex flex-col gap-3 rounded-xl border border-gray-200 p-3 dark:border-white/10 sm:flex-row sm:items-start sm:justify-between"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                  <span>#{item.sequenceNumber}</span>
                  <Tag type="info">{eventLabel(item.event)}</Tag>
                  {item.delivered ? <Tag type="success">{t("已送达")}</Tag> : <Tag type="warning">{t("未送达")}</Tag>}
                  {item.stored ? <Tag type="success">{t("已保存到本地")}</Tag> : <Tag type="warning">{t("仅在 eUICC")}</Tag>}
                  {item.onCard === false && <Tag type="info">{t("eUICC 已不保留")}</Tag>}
                </div>
                <div className="flex flex-col gap-1 pt-1">
                  <MetaLine label="ICCID" value={item.iccid} />
                  <MetaLine label={t("地址")} value={item.address} />
                  <MetaLine label="AID" value={item.aidHex} />
                  <MetaLine label={t("送达时间")} value={item.deliveredAt ? formatDateTime(item.deliveredAt) : undefined} />
                  <MetaLine label={t("已尝试")} value={item.attempts ? String(item.attempts) : undefined} />
                  <MetaLine label={t("上次失败")} value={item.lastError} />
                </div>
              </div>
              <Button
                variant="primary"
                size="small"
                className="self-start sm:self-auto"
                disabled={!item.canRetry}
                loading={retryingSeq === item.sequenceNumber}
                onClick={() => onRetry(item)}
              >
                {item.delivered ? t("再次发送") : t("重发")}
              </Button>
            </div>
          ))}
        </div>
      )}
    </Modal>
  );
}
