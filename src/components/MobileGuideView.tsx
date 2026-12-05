import React, { useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  Copy,
  ExternalLink,
  RotateCcw,
} from 'lucide-react';
import { PipelineConfig } from '../types';

interface MobileGuideViewProps {
  config: PipelineConfig;
  onCopyYaml: () => void;
  copiedYaml: boolean;
  onGoToReport: () => void;
}

const STORAGE_KEY = 'apk_cloudscan_mobile_steps_v1';

interface GuideStep {
  id: string;
  index: string;
  title: string;
  estimate: string;
  summary: string;
  details: string[];
  copyLabel?: string;
  copyValue?: string;
  actionType?: 'copy_yaml' | 'go_report';
  externalUrl?: { label: string; href: string };
}

interface FaqItem {
  id: string;
  question: string;
  answer: string;
}

const FAQ_ITEMS: FaqItem[] = [
  {
    id: 'drive-html',
    question: '运行报错「下载文件小于 1MB / 非 PK 开头」怎么办？',
    answer:
      '这是因为 Google Drive 文件未开启公开访问，云端下载到的是谷歌登录页 HTML。请在手机 Google Drive App 中点击该 APK 右侧三点菜单 →「管理访问权限」→ 将通用访问权限改为「知道链接的任何人（查看者）」，保存后重新点击 Run workflow 即可。',
  },
  {
    id: 'git-push-403',
    question: '最后一步自动提交报告到仓库报 403 Permission denied？',
    answer:
      '本 YAML 已声明 permissions: contents: write。但如果你的仓库或组织默认锁定了只读权限，请在手机浏览器打开仓库 Settings → Actions → General → 拉到底部 Workflow permissions，勾选「Read and write permissions」并点 Save。',
  },
  {
    id: 'vt-no-key',
    question: '不想现在注册 VirusTotal，能直接先跑 Defender 和 ClamAV 吗？',
    answer:
      '完全可以。流水线已做优雅降级处理：如果没有配置 VT_API_KEY，VirusTotal 步骤会自动标记为 SKIPPED 跳过，不会报错中断，Windows Defender、ClamAV 与 APK 签名权限审计都会完整出报告。后续补上 Key 再跑一次即可。',
  },
  {
    id: 'drive-quota',
    question: '如果 Google Drive 提示下载配额超限（Quota exceeded）怎么解决？',
    answer:
      '公开热门链接短时间被多次下载可能触发谷歌限流。你只需在 Google Drive 里把该 APK「制作副本」得到一个新链接，运行 Actions 时在弹窗的 drive_file_id 输入框里粘贴新 ID，无需修改 YAML 代码。',
  },
];

export const MobileGuideView: React.FC<MobileGuideViewProps> = ({
  config,
  onCopyYaml,
  copiedYaml,
  onGoToReport,
}) => {
  const [completed, setCompleted] = useState<Record<string, boolean>>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved ? JSON.parse(saved) : {};
    } catch {
      return {};
    }
  });
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [openFaq, setOpenFaq] = useState<string>('drive-html');

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(completed));
    } catch {
      // Ignore storage quota errors
    }
  }, [completed]);

  const copySnippet = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // Fallback
    }
  };

  const steps: GuideStep[] = [
    {
      id: 'step-drive',
      index: '01',
      title: '确认 Google Drive 文件已设为「知道链接的任何人可查看」',
      estimate: '约 30 秒',
      summary: 'GitHub Actions 云端服务器属于匿名访客，必须开放只读链接才能直接拉取 900MB APK。',
      details: [
        '在手机 Google Drive 找到你的游戏 APK，点右侧「⋮」→「管理访问权限」。',
        '将「受限」切换为「知道链接的任何人」，角色保持「查看者」。',
        `当前已锁定文件 ID：${config.driveFileId || '未填写'}。`,
      ],
      copyLabel: '复制当前 File ID',
      copyValue: config.driveFileId,
    },
    {
      id: 'step-repo',
      index: '02',
      title: '在手机浏览器新建或打开一个 GitHub 公开仓库',
      estimate: '约 1 分钟',
      summary: '公开仓库（Public）享受 GitHub Actions 免费无限额度，且生成的报告链接可直接发给玩家查看。',
      details: [
        '手机浏览器访问 github.com/new 登录账号（建议公开仓库，名字如 my-game-security-audit）。',
        '勾选「Add a README file」，点击 Create repository 创建仓库。',
        '如果只是自己先看报告不想公开，也可以选 Private 私有仓库（每月免费赠送 2000 分钟，足够扫几十次）。',
      ],
      externalUrl: { label: '打开 GitHub 新建仓库', href: 'https://github.com/new' },
    },
    {
      id: 'step-yaml',
      index: '03',
      title: '在仓库中新建 YAML 流水线文件并粘贴配置',
      estimate: '约 1 分钟',
      summary: '手机浏览器就能直接新建文件，无需装 Git 客户端，也不需要电脑。',
      details: [
        '进入刚建好的仓库首页，点击「Add file」→「Create new file」。',
        '在顶部文件名输入框直接粘贴下方路径（输入斜杠会自动创建文件夹）。',
        '点击下方「一键复制完整 YAML」，长按粘贴到正文框，最后点「Commit changes」保存。',
      ],
      copyLabel: '复制文件路径',
      copyValue: config.workflowFilePath,
      actionType: 'copy_yaml',
    },
    {
      id: 'step-secret',
      index: '04',
      title: '配置免费 VirusTotal API Key（强烈推荐，2 分钟搞定）',
      estimate: '约 2 分钟',
      summary: '配好后自动解锁 70+ 国际杀毒引擎检测与官方复核链接；若暂时跳过也不影响 Defender 和 ClamAV 运行。',
      details: [
        '在手机浏览器注册/登录 virustotal.com，点右上角头像 →「API key」复制你的个人免费 Key。',
        '回到你的 GitHub 仓库 → Settings → Secrets and variables → Actions → 点击「New repository secret」。',
        'Name 填入 VT_API_KEY（可点下方按钮复制），Secret 粘贴你的 Key，点 Add secret 保存。',
      ],
      copyLabel: '复制 Secret 名称 (VT_API_KEY)',
      copyValue: 'VT_API_KEY',
      externalUrl: { label: '前往 VirusTotal 获取免费 Key', href: 'https://www.virustotal.com/' },
    },
    {
      id: 'step-run',
      index: '05',
      title: '点击 Run workflow 开始云端查毒，获取玩家分享报告',
      estimate: '等待 5–9 分钟',
      summary: '全程由微软与 GitHub 服务器拉取 900MB 安装包并扫描，手机锁屏也没关系。',
      details: [
        `打开仓库顶部的「Actions」标签页 → 左侧选中「${config.workflowName}」。`,
        '点击右侧蓝色「Run workflow」按钮，核对默认已填好的 File ID，再点绿色「Run workflow」。',
        `约 6 分钟全部变绿后：点进本次运行记录页面即可直接查看汇总表格；仓库 ${config.reportDir}/latest-scan-report.md 可直接复制网址发给玩家，也可下载 scan-report.json 导入本工具生成公示文案。`,
      ],
      actionType: 'go_report',
    },
  ];

  const completedCount = steps.filter((s) => completed[s.id]).length;

  const toggleStep = (id: string) => {
    setCompleted((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="space-y-6">
      {/* Header & Progress */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900">
              手机端 5 步部署清单
            </h1>
            <p className="text-sm text-slate-600">
              全程在手机浏览器操作，不需要下载 900MB 文件到手机，勾选进度自动保存在本地。
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <div className="text-sm font-semibold text-slate-900 tabular-nums">
              已完成 {completedCount} / {steps.length} 步
            </div>
            {completedCount > 0 && (
              <button
                type="button"
                onClick={() => setCompleted({})}
                className="inline-flex items-center gap-1 min-h-[40px] px-3 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>重置勾选</span>
              </button>
            )}
          </div>
        </div>

        {/* Clean thin progress bar */}
        <div className="mt-4 h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
          <div
            className="h-full bg-blue-700 transition-transform duration-200 origin-left"
            style={{ transform: `scaleX(${completedCount / steps.length})` }}
          />
        </div>
      </section>

      {/* Step Cards */}
      <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
        {steps.map((step) => {
          const isDone = Boolean(completed[step.id]);
          return (
            <div key={step.id} className="p-5 sm:p-6">
              <div className="flex items-start gap-3.5">
                <button
                  type="button"
                  onClick={() => toggleStep(step.id)}
                  aria-label={`标记步骤 ${step.index} 为${isDone ? '未完成' : '已完成'}`}
                  className={`mt-0.5 w-7 h-7 min-w-[28px] rounded-md border flex items-center justify-center transition-colors cursor-pointer shrink-0 ${
                    isDone
                      ? 'bg-emerald-700 border-emerald-700 text-white'
                      : 'bg-white border-slate-300 text-transparent hover:border-blue-700'
                  }`}
                >
                  <Check className="w-4 h-4" />
                </button>

                <div className="min-w-0 flex-1 space-y-2.5">
                  <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
                    <span className="font-mono text-xs font-semibold text-blue-700 tabular-nums">
                      {step.index}.
                    </span>
                    <h2
                      className={`text-base font-semibold ${
                        isDone ? 'text-slate-400 line-through' : 'text-slate-900'
                      }`}
                    >
                      {step.title}
                    </h2>
                    <span className="text-xs text-slate-500">· {step.estimate}</span>
                  </div>

                  <p className="text-sm text-slate-600">{step.summary}</p>

                  <ol className="list-decimal list-inside space-y-1.5 text-sm text-slate-700 pt-1">
                    {step.details.map((line, i) => (
                      <li key={i} className="leading-relaxed">
                        {line}
                      </li>
                    ))}
                  </ol>

                  <div className="flex flex-wrap items-center gap-2.5 pt-2">
                    {step.copyValue && step.copyLabel && (
                      <button
                        type="button"
                        onClick={() => copySnippet(step.id, step.copyValue!)}
                        className="inline-flex items-center gap-1.5 min-h-[44px] px-3.5 py-2 text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        {copiedKey === step.id ? (
                          <Check className="w-3.5 h-3.5 text-emerald-700" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                        <span>{copiedKey === step.id ? '已复制' : step.copyLabel}</span>
                      </button>
                    )}

                    {step.actionType === 'copy_yaml' && (
                      <button
                        type="button"
                        onClick={onCopyYaml}
                        className={`inline-flex items-center gap-1.5 min-h-[44px] px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          copiedYaml
                            ? 'bg-emerald-700 text-white'
                            : 'bg-blue-700 hover:bg-blue-800 text-white'
                        }`}
                      >
                        {copiedYaml ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>{copiedYaml ? '完整 YAML 已复制' : '一键复制完整 YAML'}</span>
                      </button>
                    )}

                    {step.actionType === 'go_report' && (
                      <button
                        type="button"
                        onClick={onGoToReport}
                        className="inline-flex items-center gap-1.5 min-h-[44px] px-4 py-2 text-xs font-semibold bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <span>预览报告 / 导入结果 JSON →</span>
                      </button>
                    )}

                    {step.externalUrl && (
                      <a
                        href={step.externalUrl.href}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 min-h-[44px] px-3.5 py-2 text-xs font-medium text-blue-700 hover:bg-blue-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
                      >
                        <span>{step.externalUrl.label}</span>
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Troubleshooting FAQ */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">常见报错与手机操作避坑</h2>
        </div>
        <div className="divide-y divide-slate-200">
          {FAQ_ITEMS.map((item) => {
            const isOpen = openFaq === item.id;
            return (
              <div key={item.id}>
                <button
                  type="button"
                  onClick={() => setOpenFaq(isOpen ? '' : item.id)}
                  className="w-full min-h-[56px] px-5 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-50 transition-colors cursor-pointer"
                >
                  <span className="text-sm font-medium text-slate-900">{item.question}</span>
                  <ChevronDown
                    className={`w-4 h-4 text-slate-500 shrink-0 transition-transform duration-200 ${
                      isOpen ? 'rotate-180' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="px-5 pb-4 text-sm text-slate-600 leading-relaxed">
                    {item.answer}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};
