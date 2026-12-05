import { PipelineConfig, ScanReportData } from '../types';

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

export function buildPreviewReport(config: PipelineConfig): ScanReportData {
  const apkName = config.apkFileName.endsWith('.apk')
    ? config.apkFileName
    : `${config.apkFileName || 'Kitanohokano-2.5-android'}.apk`;

  return {
    isPreview: true,
    generatedAt: '2026-12-05 03:45 UTC（示例预览）',
    workflowRunUrl: 'https://github.com/your-name/your-repo/actions/runs/1234567890',
    overallStatus: 'CLEAN',
    apk: {
      fileName: apkName,
      versionLabel: config.versionLabel || '2.5',
      driveFileId: config.driveFileId || '1SKtTVMDiv8wmmbS--hu0N0zd5pUoiXQs',
      sizeBytes: 968452096, // ~923.6 MB
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      md5: '8d777f385d3dfec8815d20f7496026dc',
      packageName: 'com.indie.mygame.android',
      androidVersionName: config.versionLabel || '1.0.0',
      androidVersionCode: '100',
      minSdk: '24',
      targetSdk: '34',
      dexCount: 4,
      soCount: 12,
      totalEntries: 3842,
      codeBundleBytes: 38641152, // ~36.9 MB
      certOwner: 'CN=IndieGame Studio, O=GameDev, C=CN',
      certSha256: 'A4:7C:19:02:E8:51:44:9B:6F:10:C3:8A:2D:71:9E:55:B0:4A:11:6C:3F:88:91:2E:77:0B:5C:41:D2:90:18:63',
      permissions: [
        'android.permission.INTERNET',
        'android.permission.ACCESS_NETWORK_STATE',
        'android.permission.VIBRATE',
        'android.permission.WAKE_LOCK',
      ],
    },
    defender: {
      enabled: config.engines.defender,
      status: config.engines.defender ? 'CLEAN' : 'SKIPPED',
      engineVersion: '1.1.24090.11',
      signatureVersion: '1.421.842.0',
      durationSec: 118.4,
      threats: [],
      note: config.engines.defender
        ? '原始 APK 与 3,842 个解包文件均通过 Microsoft Defender 深度扫描，未发现威胁。'
        : '当前配置未启用此引擎。',
    },
    clamav: {
      enabled: config.engines.clamav,
      status: config.engines.clamav ? 'CLEAN' : 'SKIPPED',
      engineVersion: 'ClamAV 1.0.7 / 27482',
      scannedFiles: 3843,
      durationSec: 164.2,
      threats: [],
      note: config.engines.clamav
        ? '已解除 25MB 默认阈值（放宽至 2000MB），完成原始包及解包全文件扫描，0 检出。'
        : '当前配置未启用此引擎。',
    },
    virustotal: {
      enabled: config.engines.virustotal,
      status: config.engines.virustotal ? 'CLEAN' : 'SKIPPED',
      mode: config.vtMode,
      items: config.engines.virustotal
        ? config.vtMode === 'bundle'
          ? [
              {
                target: 'APK 核心代码审计包（全部 dex + so + Manifest）',
                sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
                sizeBytes: 38641152,
                status: 'CLEAN',
                malicious: 0,
                suspicious: 0,
                harmless: 66,
                undetected: 6,
                permalink:
                  'https://www.virustotal.com/gui/file/4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
                note: '云端即时上传并完成 72 引擎检测',
              },
            ]
          : [
              {
                target: 'classes.dex',
                sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
                sizeBytes: 8421376,
                status: 'CLEAN',
                malicious: 0,
                suspicious: 0,
                harmless: 64,
                undetected: 8,
                permalink:
                  'https://www.virustotal.com/gui/file/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
                note: '已完成 72 引擎检测',
              },
              {
                target: 'lib/arm64-v8a/libil2cpp.so',
                sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
                sizeBytes: 24117248,
                status: 'CLEAN',
                malicious: 0,
                suspicious: 0,
                harmless: 65,
                undetected: 7,
                permalink:
                  'https://www.virustotal.com/gui/file/2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
                note: '已完成 72 引擎检测',
              },
            ]
        : [],
      note: config.engines.virustotal
        ? '已绕开 650MB 上限，完成核心可执行代码 70+ 引擎复核。'
        : '当前配置未启用此引擎。',
    },
  };
}

export function parseImportedReportJson(rawText: string): {
  report?: ScanReportData;
  error?: string;
} {
  try {
    const data = JSON.parse(rawText);
    if (!data || typeof data !== 'object' || !data.apk || !data.overallStatus) {
      return {
        error: 'JSON 结构不匹配：请导入由本流水线生成的 scan-report.json 文件。',
      };
    }
    const normalized: ScanReportData = {
      isPreview: false,
      generatedAt: String(data.generatedAt || '未知时间'),
      workflowRunUrl: data.workflowRunUrl ? String(data.workflowRunUrl) : undefined,
      overallStatus:
        data.overallStatus === 'THREAT_DETECTED' || data.overallStatus === 'PARTIAL_WARNING'
          ? data.overallStatus
          : 'CLEAN',
      apk: {
        fileName: String(data.apk.fileName || 'unknown.apk'),
        versionLabel: String(data.apk.versionLabel || '-'),
        driveFileId: String(data.apk.driveFileId || '-'),
        sizeBytes: Number(data.apk.sizeBytes || 0),
        sha256: String(data.apk.sha256 || '-'),
        md5: String(data.apk.md5 || '-'),
        packageName: String(data.apk.packageName || '-'),
        androidVersionName: String(data.apk.androidVersionName || '-'),
        androidVersionCode: String(data.apk.androidVersionCode || '-'),
        minSdk: String(data.apk.minSdk || '-'),
        targetSdk: String(data.apk.targetSdk || '-'),
        dexCount: Number(data.apk.dexCount || 0),
        soCount: Number(data.apk.soCount || 0),
        totalEntries: Number(data.apk.totalEntries || 0),
        codeBundleBytes: Number(data.apk.codeBundleBytes || 0),
        certOwner: String(data.apk.certOwner || '-'),
        certSha256: String(data.apk.certSha256 || '-'),
        permissions: Array.isArray(data.apk.permissions)
          ? data.apk.permissions.map(String)
          : [],
      },
      defender: {
        enabled: Boolean(data.defender?.enabled),
        status: data.defender?.status || 'SKIPPED',
        engineVersion: String(data.defender?.engineVersion || '-'),
        signatureVersion: String(data.defender?.signatureVersion || '-'),
        durationSec: Number(data.defender?.durationSec || 0),
        threats: Array.isArray(data.defender?.threats) ? data.defender.threats.map(String) : [],
        note: data.defender?.note ? String(data.defender.note) : undefined,
      },
      clamav: {
        enabled: Boolean(data.clamav?.enabled),
        status: data.clamav?.status || 'SKIPPED',
        engineVersion: String(data.clamav?.engineVersion || '-'),
        scannedFiles: Number(data.clamav?.scannedFiles || 0),
        durationSec: Number(data.clamav?.durationSec || 0),
        threats: Array.isArray(data.clamav?.threats) ? data.clamav.threats.map(String) : [],
        note: data.clamav?.note ? String(data.clamav.note) : undefined,
      },
      virustotal: {
        enabled: Boolean(data.virustotal?.enabled),
        status: data.virustotal?.status || 'SKIPPED',
        mode: data.virustotal?.mode === 'per_file' ? 'per_file' : 'bundle',
        items: Array.isArray(data.virustotal?.items) ? data.virustotal.items : [],
        note: data.virustotal?.note ? String(data.virustotal.note) : undefined,
      },
    };
    return { report: normalized };
  } catch {
    return { error: 'JSON 解析失败：请检查复制内容是否完整无截断。' };
  }
}

export function buildPlayerAnnouncement(report: ScanReportData): string {
  const verdictText =
    report.overallStatus === 'CLEAN'
      ? '全部引擎检测通过（0 威胁）'
      : report.overallStatus === 'THREAT_DETECTED'
        ? '存在报毒告警（请先排查后再发布）'
        : '已完成云端查毒（部分引擎跳过）';

  const vtLine =
    report.virustotal.enabled && report.virustotal.items.length > 0
      ? report.virustotal.items
          .map((item) => {
            const total = item.malicious + item.suspicious + item.harmless + item.undetected;
            return `- VirusTotal（${item.target}）：${item.malicious}/${total} 报毒 → ${item.permalink}`;
          })
          .join('\n')
      : `- VirusTotal：${report.virustotal.note || '未启用'}`;

  return [
    `【游戏安装包公开查毒说明】`,
    `文件名：${report.apk.fileName}（${report.apk.versionLabel}，${formatBytes(report.apk.sizeBytes)}）`,
    `检测结论：${verdictText}`,
    `检测时间：${report.generatedAt}`,
    ``,
    `1. 防篡改校验（下载后可自行比对）：`,
    `SHA-256: ${report.apk.sha256}`,
    `签名指纹: ${report.apk.certSha256}`,
    ``,
    `2. GitHub Actions 云端第三方引擎实测：`,
    `- Microsoft Defender：${report.defender.status}（病毒库 ${report.defender.signatureVersion}）`,
    `- ClamAV 大文件全盘扫描：${report.clamav.status}（扫描 ${report.clamav.scannedFiles} 项）`,
    vtLine,
    report.workflowRunUrl ? `\n原始云端运行记录（不可篡改）：${report.workflowRunUrl}` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function buildStandaloneHtmlCertificate(report: ScanReportData): string {
  const statusLabel =
    report.overallStatus === 'CLEAN'
      ? '检测通过 · 0 威胁'
      : report.overallStatus === 'THREAT_DETECTED'
        ? '检测到潜在风险项'
        : '扫描完成（部分项需留意）';

  const statusColor =
    report.overallStatus === 'CLEAN'
      ? '#15803d'
      : report.overallStatus === 'THREAT_DETECTED'
        ? '#b91c1c'
        : '#b45309';

  const vtHtml =
    report.virustotal.items.length > 0
      ? report.virustotal.items
          .map((item) => {
            const total = item.malicious + item.suspicious + item.harmless + item.undetected;
            return `<tr><td>${escapeHtml(item.target)}</td><td style="font-family:monospace">${item.malicious} / ${total}</td><td><a href="${escapeHtml(item.permalink)}" target="_blank" rel="noopener">VirusTotal 官方复核</a></td></tr>`;
          })
          .join('')
      : `<tr><td colspan="3">${escapeHtml(report.virustotal.note || '未上传 VirusTotal')}</td></tr>`;

  const permsHtml =
    report.apk.permissions.length > 0
      ? report.apk.permissions
          .map((p) => `<li style="font-family:monospace;font-size:12px;margin:4px 0">${escapeHtml(p)}</li>`)
          .join('')
      : '<li>未检测到声明权限</li>';

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>APK 查毒安全凭证 — ${escapeHtml(report.apk.fileName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; line-height: 1.6; }
  .sheet { max-width: 860px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .verdict { font-size: 15px; font-weight: 700; color: ${statusColor}; margin-bottom: 16px; }
  .meta { font-size: 13px; color: #475569; margin-bottom: 24px; }
  h2 { font-size: 15px; margin: 24px 0 10px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }
  th { width: 180px; color: #475569; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 2px 6px; border-radius: 4px; word-break: break-all; }
  a { color: #1d4ed8; }
</style>
</head>
<body>
  <div class="sheet">
    <h1>APK 云端多引擎查毒报告</h1>
    <div class="verdict">${escapeHtml(statusLabel)}</div>
    <div class="meta">检测时间：${escapeHtml(report.generatedAt)} · 文件：${escapeHtml(report.apk.fileName)} (${escapeHtml(report.apk.versionLabel)})</div>
    <h2>1. 安装包指纹与基础审计</h2>
    <table>
      <tr><th>文件体积</th><td>${escapeHtml(formatBytes(report.apk.sizeBytes))}</td></tr>
      <tr><th>SHA-256</th><td><code>${escapeHtml(report.apk.sha256)}</code></td></tr>
      <tr><th>MD5</th><td><code>${escapeHtml(report.apk.md5)}</code></td></tr>
      <tr><th>Android 包名</th><td><code>${escapeHtml(report.apk.packageName)}</code>（Min SDK ${escapeHtml(report.apk.minSdk)} / Target SDK ${escapeHtml(report.apk.targetSdk)}）</td></tr>
      <tr><th>签名证书主体</th><td>${escapeHtml(report.apk.certOwner)}</td></tr>
      <tr><th>签名 SHA-256</th><td><code>${escapeHtml(report.apk.certSha256)}</code></td></tr>
    </table>
    <h2>2. 权威引擎扫描明细</h2>
    <table>
      <tr><th>Microsoft Defender</th><td><strong>${escapeHtml(report.defender.status)}</strong> · ${escapeHtml(report.defender.note || '-')}</td></tr>
      <tr><th>ClamAV</th><td><strong>${escapeHtml(report.clamav.status)}</strong> · ${escapeHtml(report.clamav.note || '-')}</td></tr>
      <tr><th>VirusTotal (70+ 引擎)</th><td><strong>${escapeHtml(report.virustotal.status)}</strong> · ${escapeHtml(report.virustotal.note || '-')}</td></tr>
    </table>
    <h2>3. VirusTotal 可复核链接</h2>
    <table>
      <tr><th>扫描对象</th><th>报毒 / 总引擎</th><th>官方链接</th></tr>
      ${vtHtml}
    </table>
    <h2>4. Android 声明权限（${report.apk.permissions.length} 项）</h2>
    <ul>${permsHtml}</ul>
  </div>
</body>
</html>`;
}
