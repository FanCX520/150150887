import { DriveParseResult, PipelineConfig } from '../types';

export const DEFAULT_DRIVE_URL =
  'https://drive.google.com/file/d/1SKtTVMDiv8wmmbS--hu0N0zd5pUoiXQs/view?usp=drive_link';

export const DEFAULT_CONFIG: PipelineConfig = {
  driveInput: DEFAULT_DRIVE_URL,
  driveFileId: '1SKtTVMDiv8wmmbS--hu0N0zd5pUoiXQs',
  apkFileName: 'my-game-release.apk',
  versionLabel: 'v1.0.0',
  workflowName: 'APK Cloud Antivirus Audit',
  workflowFilePath: '.github/workflows/apk-virus-scan.yml',
  engines: {
    defender: true,
    clamav: true,
    virustotal: true,
    apkAudit: true,
  },
  vtMode: 'bundle',
  outputs: {
    stepSummary: true,
    htmlArtifact: true,
    commitToRepo: true,
  },
  reportDir: 'reports',
  failOnThreat: true,
};

export function parseGoogleDriveInput(input: string): DriveParseResult {
  const trimmed = input.trim();
  if (!trimmed) {
    return { fileId: '', valid: false, reason: '请粘贴 Google Drive 分享链接或 File ID' };
  }

  // Match /file/d/<ID>/
  const filePathMatch = trimmed.match(/\/file\/d\/([a-zA-Z0-9_-]{15,})/);
  if (filePathMatch) {
    return { fileId: filePathMatch[1], valid: true };
  }

  // Match ?id=<ID> or &id=<ID>
  const queryIdMatch = trimmed.match(/[?&]id=([a-zA-Z0-9_-]{15,})/);
  if (queryIdMatch) {
    return { fileId: queryIdMatch[1], valid: true };
  }

  // Match raw File ID
  if (/^[a-zA-Z0-9_-]{15,}$/.test(trimmed)) {
    return { fileId: trimmed, valid: true };
  }

  return {
    fileId: '',
    valid: false,
    reason: '未能识别 Google Drive 文件 ID，请检查链接是否完整（需包含 /file/d/xxx 或 id=xxx）',
  };
}

function sanitizeYamlSingleQuoted(val: string, fallback: string): string {
  const clean = (val || fallback).trim().replace(/[\r\n]/g, '');
  return clean.replace(/'/g, "''");
}

function sanitizePathSegment(val: string, fallback: string): string {
  const clean = (val || fallback)
    .trim()
    .replace(/^\/+|\/+$/g, '')
    .replace(/[^a-zA-Z0-9._/-]/g, '');
  return clean || fallback;
}

export function generateWorkflowYaml(config: PipelineConfig): string {
  const fileId = sanitizeYamlSingleQuoted(
    config.driveFileId || '1SKtTVMDiv8wmmbS--hu0N0zd5pUoiXQs',
    '1SKtTVMDiv8wmmbS--hu0N0zd5pUoiXQs',
  );
  const apkName = sanitizeYamlSingleQuoted(
    config.apkFileName.endsWith('.apk') ? config.apkFileName : `${config.apkFileName || 'game'}.apk`,
    'my-game-release.apk',
  );
  const versionLabel = sanitizeYamlSingleQuoted(config.versionLabel || 'v1.0.0', 'v1.0.0');
  const workflowName = sanitizeYamlSingleQuoted(
    config.workflowName || 'APK Cloud Antivirus Audit',
    'APK Cloud Antivirus Audit',
  );
  const reportDir = sanitizePathSegment(config.reportDir, 'reports');

  const runDefender = config.engines.defender;
  const runLinux = config.engines.clamav || config.engines.virustotal || config.engines.apkAudit;
  const needsJobs: string[] = [];
  if (runDefender) needsJobs.push('defender_scan');
  if (runLinux) needsJobs.push('linux_scan');

  const lines: string[] = [];

  lines.push(`# ==============================================================================`);
  lines.push(`# ${workflowName}`);
  lines.push(`# 专为 900MB+ Android APK 设计的 GitHub Actions 云端自动查毒流水线`);
  lines.push(`# 保存路径: ${config.workflowFilePath}`);
  lines.push(`# ==============================================================================`);
  lines.push(`name: '${workflowName}'`);
  lines.push(``);
  lines.push(`on:`);
  lines.push(`  workflow_dispatch:`);
  lines.push(`    inputs:`);
  lines.push(`      drive_file_id:`);
  lines.push(`        description: 'Google Drive 文件 ID（已预填你的 APK，新版本可直接替换）'`);
  lines.push(`        required: true`);
  lines.push(`        default: '${fileId}'`);
  lines.push(`      apk_name:`);
  lines.push(`        description: 'APK 显示文件名'`);
  lines.push(`        required: true`);
  lines.push(`        default: '${apkName}'`);
  lines.push(`      version_label:`);
  lines.push(`        description: '游戏版本号（将写入查毒报告标题）'`);
  lines.push(`        required: false`);
  lines.push(`        default: '${versionLabel}'`);
  if (config.engines.virustotal) {
    lines.push(`      enable_virustotal:`);
    lines.push(`        description: '启用 VirusTotal 70+ 引擎检测（需在仓库 Secrets 配置 VT_API_KEY）'`);
    lines.push(`        type: boolean`);
    lines.push(`        default: true`);
  }
  lines.push(``);
  lines.push(`permissions:`);
  lines.push(`  contents: ${config.outputs.commitToRepo ? 'write' : 'read'}`);
  lines.push(`  actions: read`);
  lines.push(``);
  lines.push(`jobs:`);

  // ---------------------------------------------------------------------------
  // JOB 1: Windows Defender (windows-latest)
  // ---------------------------------------------------------------------------
  if (runDefender) {
    lines.push(`  # ---------------------------------------------------------------------------`);
    lines.push(`  # 任务 1: Microsoft Windows Defender 全量查杀（原始 APK + 解包全文件）`);
    lines.push(`  # ---------------------------------------------------------------------------`);
    lines.push(`  defender_scan:`);
    lines.push(`    name: 'Windows Defender 查毒'`);
    lines.push(`    runs-on: windows-latest`);
    lines.push(`    timeout-minutes: 45`);
    lines.push(`    steps:`);
    lines.push(`      - name: '配置 Python 与 gdown 云盘拉取工具'`);
    lines.push(`        uses: actions/setup-python@v5`);
    lines.push(`        with:`);
    lines.push(`          python-version: '3.11'`);
    lines.push(``);
    lines.push(`      - name: '安装 gdown'`);
    lines.push(`        shell: pwsh`);
    lines.push(`        run: pip install --quiet --upgrade gdown`);
    lines.push(``);
    lines.push(`      - name: '从 Google Drive 拉取 APK 并校验文件头'`);
    lines.push(`        shell: pwsh`);
    lines.push(`        env:`);
    lines.push(`          DRIVE_FILE_ID: \${{ inputs.drive_file_id }}`);
    lines.push(`        run: |`);
    lines.push(`          New-Item -ItemType Directory -Force -Path "$env:RUNNER_TEMP\\scan\\unpacked" | Out-Null`);
    lines.push(`          $apkPath = "$env:RUNNER_TEMP\\scan\\target.apk"`);
    lines.push(`          gdown --id "$env:DRIVE_FILE_ID" --fuzzy -O "$apkPath"`);
    lines.push(`          if (-not (Test-Path $apkPath)) { throw "Google Drive 下载失败，请检查分享权限是否为「知道链接的任何人可查看」" }`);
    lines.push(`          $size = (Get-Item $apkPath).Length`);
    lines.push(`          Write-Host "已下载 APK 大小: $([Math]::Round($size / 1MB, 2)) MB"`);
    lines.push(`          if ($size -lt 1048576) { throw "下载文件小于 1MB，可能误下载了 Google Drive 权限提示网页，请确认公开链接设置。" }`);
    lines.push(`          $header = [System.IO.File]::ReadAllBytes($apkPath)[0..1]`);
    lines.push(`          if ($header[0] -ne 0x50 -or $header[1] -ne 0x4B) { throw "文件魔数不是合法 APK/ZIP（非 PK 开头），请检查云盘文件链接。" }`);
    lines.push(``);
    lines.push(`      - name: '解包 APK 以便 Defender 深度检测内部 dex/so'`);
    lines.push(`        shell: pwsh`);
    lines.push(`        run: |`);
    lines.push(`          python -c "import os, zipfile; apk=os.path.join(os.environ['RUNNER_TEMP'],'scan','target.apk'); out=os.path.join(os.environ['RUNNER_TEMP'],'scan','unpacked'); z=zipfile.ZipFile(apk); z.extractall(out); print('Extracted entries:', len(z.namelist()))"`);
    lines.push(``);
    lines.push(`      - name: '更新 Microsoft Defender 病毒库并执行全盘扫描'`);
    lines.push(`        shell: pwsh`);
    lines.push(`        run: |`);
    lines.push(`          $mp = "$env:ProgramFiles\\Windows Defender\\MpCmdRun.exe"`);
    lines.push(`          $start = Get-Date`);
    lines.push(`          Write-Host "正在更新 Defender 病毒特征库..."`);
    lines.push(`          & $mp -SignatureUpdate | Out-Host`);
    lines.push(``);
    lines.push(`          $statusObj = Get-MpComputerStatus`);
    lines.push(`          $engineVer = if ($statusObj.AMEngineVersion) { $statusObj.AMEngineVersion } else { "Windows Defender Built-in" }`);
    lines.push(`          $sigVer = if ($statusObj.AntivirusSignatureVersion) { $statusObj.AntivirusSignatureVersion } else { "Latest" }`);
    lines.push(``);
    lines.push(`          $scanDir = "$env:RUNNER_TEMP\\scan"`);
    lines.push(`          Write-Host "开始扫描原始 APK 与全部解包文件..."`);
    lines.push(`          $output = & $mp -Scan -ScanType 3 -File $scanDir -DisableRemediation 2>&1 | Out-String`);
    lines.push(`          $exitCode = $LASTEXITCODE`);
    lines.push(`          $duration = [Math]::Round(((Get-Date) - $start).TotalSeconds, 1)`);
    lines.push(`          Write-Host $output`);
    lines.push(``);
    lines.push(`          $threats = @()`);
    lines.push(`          foreach ($line in ($output -split "\`n")) {`);
    lines.push(`            if ($line -match "Threat\\s*:\\s*(.+)") { $threats += $Matches[1].Trim() }`);
    lines.push(`          }`);
    lines.push(`          $verdict = if ($exitCode -eq 0) { "CLEAN" } elseif ($exitCode -eq 2) { "THREAT_DETECTED" } else { "ERROR" }`);
    lines.push(`          $note = if ($verdict -eq "CLEAN") { "原始 APK 与全部解包文件均通过 Microsoft Defender 深度扫描，未发现威胁。" } elseif ($verdict -eq "THREAT_DETECTED") { "Defender 检测到潜在风险项，请核查 threats 详情。" } else { "扫描返回异常退出码: $exitCode" }`);
    lines.push(``);
    lines.push(`          $result = [ordered]@{`);
    lines.push(`            enabled = $true`);
    lines.push(`            status = $verdict`);
    lines.push(`            engineVersion = $engineVer`);
    lines.push(`            signatureVersion = $sigVer`);
    lines.push(`            durationSec = $duration`);
    lines.push(`            threats = $threats`);
    lines.push(`            note = $note`);
    lines.push(`          }`);
    lines.push(`          $result | ConvertTo-Json -Depth 5 | Set-Content -Path "defender-result.json" -Encoding UTF8`);
    lines.push(``);
    lines.push(`      - name: '上传 Defender 扫描中间结果'`);
    lines.push(`        uses: actions/upload-artifact@v4`);
    lines.push(`        with:`);
    lines.push(`          name: defender-result`);
    lines.push(`          path: defender-result.json`);
    lines.push(`          retention-days: 1`);
    lines.push(``);
  }

  // ---------------------------------------------------------------------------
  // JOB 2: Linux ClamAV + APK Audit + VirusTotal v3 (ubuntu-latest)
  // ---------------------------------------------------------------------------
  if (runLinux) {
    lines.push(`  # ---------------------------------------------------------------------------`);
    lines.push(`  # 任务 2: Linux 侧校验（哈希 + APK 签名权限审计 + ClamAV 大文件扫描 + VirusTotal）`);
    lines.push(`  # ---------------------------------------------------------------------------`);
    lines.push(`  linux_scan:`);
    lines.push(`    name: 'ClamAV + VirusTotal + APK 审计'`);
    lines.push(`    runs-on: ubuntu-latest`);
    lines.push(`    timeout-minutes: 55`);
    lines.push(`    steps:`);
    lines.push(`      - name: '配置 Python 3.11'`);
    lines.push(`        uses: actions/setup-python@v5`);
    lines.push(`        with:`);
    lines.push(`          python-version: '3.11'`);
    lines.push(``);
    lines.push(`      - name: '安装依赖工具（gdown / requests${config.engines.clamav ? ' / ClamAV' : ''}）'`);
    lines.push(`        run: |`);
    lines.push(`          pip install --quiet --upgrade gdown requests`);
    if (config.engines.clamav) {
      lines.push(`          sudo apt-get update -qq`);
      lines.push(`          sudo apt-get install -y -qq clamav clamav-daemon`);
      lines.push(`          sudo systemctl stop clamav-freshclam || true`);
      lines.push(`          sudo freshclam || true`);
    }
    lines.push(``);
    lines.push(`      - name: '从 Google Drive 拉取 APK 并计算完整哈希与解包'`);
    lines.push(`        env:`);
    lines.push(`          DRIVE_FILE_ID: \${{ inputs.drive_file_id }}`);
    lines.push(`        run: |`);
    lines.push(`          mkdir -p /tmp/apkscan/unpacked`);
    lines.push(`          gdown --id "$DRIVE_FILE_ID" --fuzzy -O /tmp/apkscan/target.apk`);
    lines.push(`          python3 - << 'PYEOF'`);
    lines.push(`          import hashlib, json, os, zipfile, sys`);
    lines.push(`          apk = "/tmp/apkscan/target.apk"`);
    lines.push(`          if not os.path.exists(apk):`);
    lines.push(`              sys.exit("下载失败：未找到 target.apk")`);
    lines.push(`          size = os.path.getsize(apk)`);
    lines.push(`          if size < 1048576:`);
    lines.push(`              sys.exit(f"下载文件仅 {size} 字节，可能是 Google Drive 未开放公开链接导致返回了 HTML 页面。")`);
    lines.push(`          with open(apk, "rb") as f:`);
    lines.push(`              magic = f.read(4)`);
    lines.push(`          if magic[:2] != b"PK":`);
    lines.push(`              sys.exit("文件不是合法 APK/ZIP 格式（缺少 PK 文件头）。")`);
    lines.push(`          h256, hmd5 = hashlib.sha256(), hashlib.md5()`);
    lines.push(`          with open(apk, "rb") as f:`);
    lines.push(`              for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):`);
    lines.push(`                  h256.update(chunk)`);
    lines.push(`                  hmd5.update(chunk)`);
    lines.push(`          dex_count, so_count = 0, 0`);
    lines.push(`          with zipfile.ZipFile(apk, "r") as z:`);
    lines.push(`              names = z.namelist()`);
    lines.push(`              for n in names:`);
    lines.push(`                  if n.endswith(".dex"): dex_count += 1`);
    lines.push(`                  if n.startswith("lib/") and n.endswith(".so"): so_count += 1`);
    lines.push(`              z.extractall("/tmp/apkscan/unpacked")`);
    lines.push(`          meta = {`);
    lines.push(`              "sizeBytes": size,`);
    lines.push(`              "sha256": h256.hexdigest(),`);
    lines.push(`              "md5": hmd5.hexdigest(),`);
    lines.push(`              "dexCount": dex_count,`);
    lines.push(`              "soCount": so_count,`);
    lines.push(`              "totalEntries": len(names),`);
    lines.push(`          }`);
    lines.push(`          with open("/tmp/apkscan/meta.json", "w") as out:`);
    lines.push(`              json.dump(meta, out, indent=2)`);
    lines.push(`          print("APK 校验通过:", json.dumps(meta))`);
    lines.push(`          PYEOF`);
    lines.push(``);

    if (config.engines.apkAudit) {
      lines.push(`      - name: '解析 APK 包名、签名证书与权限清单（aapt2 / keytool）'`);
      lines.push(`        run: |`);
      lines.push(`          python3 - << 'PYEOF'`);
      lines.push(`          import glob, json, re, subprocess`);
      lines.push(`          apk = "/tmp/apkscan/target.apk"`);
      lines.push(`          info = {`);
      lines.push(`              "packageName": "未识别",`);
      lines.push(`              "androidVersionName": "未知",`);
      lines.push(`              "androidVersionCode": "-",`);
      lines.push(`              "minSdk": "-",`);
      lines.push(`              "targetSdk": "-",`);
      lines.push(`              "certOwner": "未检测到签名信息",`);
      lines.push(`              "certSha256": "-",`);
      lines.push(`              "permissions": [],`);
      lines.push(`          }`);
      lines.push(`          aapt_list = sorted(glob.glob("/usr/local/lib/android/sdk/build-tools/*/aapt2"))`);
      lines.push(`          if aapt_list:`);
      lines.push(`              aapt = aapt_list[-1]`);
      lines.push(`              p = subprocess.run([aapt, "dump", "badging", apk], capture_output=True, text=True)`);
      lines.push(`              txt = p.stdout`);
      lines.push(`              m = re.search(r"package: name='([^']+)' versionCode='([^']*)' versionName='([^']*)'", txt)`);
      lines.push(`              if m:`);
      lines.push(`                  info["packageName"], info["androidVersionCode"], info["androidVersionName"] = m.group(1), m.group(2), m.group(3)`);
      lines.push(`              ms = re.search(r"sdkVersion:'([^']+)'", txt)`);
      lines.push(`              ts = re.search(r"targetSdkVersion:'([^']+)'", txt)`);
      lines.push(`              if ms: info["minSdk"] = ms.group(1)`);
      lines.push(`              if ts: info["targetSdk"] = ts.group(1)`);
      lines.push(`              perms = sorted(set(re.findall(r"uses-permission: name='([^']+)'", txt)))`);
      lines.push(`              info["permissions"] = perms`);
      lines.push(`          cert = subprocess.run(["keytool", "-printcert", "-jarfile", apk], capture_output=True, text=True)`);
      lines.push(`          if cert.returncode == 0:`);
      lines.push(`              mo = re.search(r"Owner:\\s*(.+)", cert.stdout)`);
      lines.push(`              m256 = re.search(r"SHA256:\\s*([0-9A-Fa-f:]+)", cert.stdout)`);
      lines.push(`              if mo: info["certOwner"] = mo.group(1).strip()`);
      lines.push(`              if m256: info["certSha256"] = m256.group(1).strip()`);
      lines.push(`          with open("/tmp/apkscan/audit.json", "w") as out:`);
      lines.push(`              json.dump(info, out, indent=2, ensure_ascii=False)`);
      lines.push(`          print("APK 审计完成:", info["packageName"], "权限数:", len(info["permissions"]))`);
      lines.push(`          PYEOF`);
      lines.push(``);
    }

    if (config.engines.clamav) {
      lines.push(`      - name: 'ClamAV 大文件全量扫描（解除 25MB 默认上限）'`);
      lines.push(`        run: |`);
      lines.push(`          python3 - << 'PYEOF'`);
      lines.push(`          import json, re, subprocess, time`);
      lines.push(`          t0 = time.time()`);
      lines.push(`          ver = subprocess.run(["clamscan", "--version"], capture_output=True, text=True).stdout.strip()`);
      lines.push(`          cmd = [`);
      lines.push(`              "clamscan", "-r", "--infected",`);
      lines.push(`              "--max-filesize=2000M",`);
      lines.push(`              "--max-scansize=4000M",`);
      lines.push(`              "/tmp/apkscan/target.apk",`);
      lines.push(`              "/tmp/apkscan/unpacked",`);
      lines.push(`          ]`);
      lines.push(`          proc = subprocess.run(cmd, capture_output=True, text=True)`);
      lines.push(`          duration = round(time.time() - t0, 1)`);
      lines.push(`          out = proc.stdout + "\\n" + proc.stderr`);
      lines.push(`          print(out[-4000:])`);
      lines.push(`          threats = [line.strip() for line in proc.stdout.splitlines() if "FOUND" in line]`);
      lines.push(`          m_files = re.search(r"Scanned files:\\s*(\\d+)", proc.stdout)`);
      lines.push(`          scanned = int(m_files.group(1)) if m_files else 0`);
      lines.push(`          if proc.returncode == 0:`);
      lines.push(`              status = "CLEAN"`);
      lines.push(`              note = f"已强制放开大文件上限（2000MB），完成 {scanned} 个文件与原始 APK 全量扫描，0 检出。"`);
      lines.push(`          elif proc.returncode == 1:`);
      lines.push(`              status = "THREAT_DETECTED"`);
      lines.push(`              note = f"ClamAV 检出 {len(threats)} 项告警，请查看详情。"`);
      lines.push(`          else:`);
      lines.push(`              status = "ERROR"`);
      lines.push(`              note = f"ClamAV 退出码 {proc.returncode}"`);
      lines.push(`          res = {`);
      lines.push(`              "enabled": True,`);
      lines.push(`              "status": status,`);
      lines.push(`              "engineVersion": ver or "ClamAV",`);
      lines.push(`              "scannedFiles": scanned,`);
      lines.push(`              "durationSec": duration,`);
      lines.push(`              "threats": threats,`);
      lines.push(`              "note": note,`);
      lines.push(`          }`);
      lines.push(`          with open("/tmp/apkscan/clamav.json", "w") as f:`);
      lines.push(`              json.dump(res, f, indent=2, ensure_ascii=False)`);
      lines.push(`          PYEOF`);
      lines.push(``);
    }

    if (config.engines.virustotal) {
      lines.push(`      - name: 'VirusTotal API v3 核心可执行文件联合查毒（突破 650MB 限制）'`);
      lines.push(`        env:`);
      lines.push(`          VT_API_KEY: \${{ secrets.VT_API_KEY }}`);
      lines.push(`          ENABLE_VT: \${{ inputs.enable_virustotal }}`);
      lines.push(`          VT_MODE: '${config.vtMode}'`);
      lines.push(`        run: |`);
      lines.push(`          python3 - << 'PYEOF'`);
      lines.push(`          import hashlib, json, os, time, zipfile, requests`);
      lines.push(`          apk = "/tmp/apkscan/target.apk"`);
      lines.push(`          with open("/tmp/apkscan/meta.json") as f:`);
      lines.push(`              meta = json.load(f)`);
      lines.push(`          api_key = os.environ.get("VT_API_KEY", "").strip()`);
      lines.push(`          enabled_flag = os.environ.get("ENABLE_VT", "true").lower() == "true"`);
      lines.push(`          mode = os.environ.get("VT_MODE", "bundle")`);
      lines.push(`          headers = {"x-apikey": api_key}`);
      lines.push(``);
      lines.push(`          def sha256_file(path):`);
      lines.push(`              h = hashlib.sha256()`);
      lines.push(`              with open(path, "rb") as fp:`);
      lines.push(`                  for c in iter(lambda: fp.read(4 * 1024 * 1024), b""):`);
      lines.push(`                      h.update(c)`);
      lines.push(`              return h.hexdigest()`);
      lines.push(``);
      lines.push(`          def parse_stats(stats, target, sha, sz, note=""):`);
      lines.push(`              mal = int(stats.get("malicious", 0))`);
      lines.push(`              sus = int(stats.get("suspicious", 0))`);
      lines.push(`              harm = int(stats.get("harmless", 0))`);
      lines.push(`              und = int(stats.get("undetected", 0))`);
      lines.push(`              st = "THREAT_DETECTED" if mal > 0 else "CLEAN"`);
      lines.push(`              return {`);
      lines.push(`                  "target": target, "sha256": sha, "sizeBytes": sz, "status": st,`);
      lines.push(`                  "malicious": mal, "suspicious": sus, "harmless": harm, "undetected": und,`);
      lines.push(`                  "permalink": f"https://www.virustotal.com/gui/file/{sha}", "note": note`);
      lines.push(`              }`);
      lines.push(``);
      lines.push(`          def vt_check_or_upload(path, label):`);
      lines.push(`              sha = sha256_file(path)`);
      lines.push(`              sz = os.path.getsize(path)`);
      lines.push(`              r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha}", headers=headers, timeout=30)`);
      lines.push(`              if r.status_code == 200:`);
      lines.push(`                  stats = r.json()["data"]["attributes"]["last_analysis_stats"]`);
      lines.push(`                  return parse_stats(stats, label, sha, sz, "命中 VirusTotal 已有分析记录")`);
      lines.push(`              if sz > 640 * 1024 * 1024:`);
      lines.push(`                  return {"target": label, "sha256": sha, "sizeBytes": sz, "status": "SKIPPED", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "permalink": f"https://www.virustotal.com/gui/file/{sha}", "note": "超过 VT 650MB 上限，跳过直传"}`);
      lines.push(`              if sz <= 32 * 1024 * 1024:`);
      lines.push(`                  upload_url = "https://www.virustotal.com/api/v3/files"`);
      lines.push(`              else:`);
      lines.push(`                  u = requests.get("https://www.virustotal.com/api/v3/files/upload_url", headers=headers, timeout=30)`);
      lines.push(`                  u.raise_for_status()`);
      lines.push(`                  upload_url = u.json()["data"]`);
      lines.push(`              with open(path, "rb") as fp:`);
      lines.push(`                  up = requests.post(upload_url, headers=headers, files={"file": (os.path.basename(path), fp)}, timeout=300)`);
      lines.push(`              up.raise_for_status()`);
      lines.push(`              aid = up.json()["data"]["id"]`);
      lines.push(`              for _ in range(24):`);
      lines.push(`                  time.sleep(15)`);
      lines.push(`                  ar = requests.get(f"https://www.virustotal.com/api/v3/analyses/{aid}", headers=headers, timeout=30)`);
      lines.push(`                  if ar.status_code == 200:`);
      lines.push(`                      attr = ar.json()["data"]["attributes"]`);
      lines.push(`                      if attr.get("status") == "completed":`);
      lines.push(`                          return parse_stats(attr.get("stats", {}), label, sha, sz, "云端即时上传并完成 70+ 引擎检测")`);
      lines.push(`              return {"target": label, "sha256": sha, "sizeBytes": sz, "status": "SKIPPED", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "permalink": f"https://www.virustotal.com/gui/file/{sha}", "note": "已提交分析，请点击链接查看最终结果"}`);
      lines.push(``);
      lines.push(`          # 提取核心可执行代码（classes*.dex + AndroidManifest.xml + lib/**/*.so）`);
      lines.push(`          bundle_path = "/tmp/apkscan/apk-code-core.zip"`);
      lines.push(`          extracted_bins = []`);
      lines.push(`          with zipfile.ZipFile(apk, "r") as zin, zipfile.ZipFile(bundle_path, "w", zipfile.ZIP_DEFLATED) as zout:`);
      lines.push(`              for item in zin.infolist():`);
      lines.push(`                  n = item.filename`);
      lines.push(`                  if n.endswith(".dex") or n == "AndroidManifest.xml" or (n.startswith("lib/") and n.endswith(".so")):`);
      lines.push(`                      data = zin.read(n)`);
      lines.push(`                      zout.writestr(n, data)`);
      lines.push(`                      if n.endswith(".dex") or n.endswith(".so"):`);
      lines.push(`                          extracted_bins.append((n, os.path.join("/tmp/apkscan/unpacked", n), item.file_size))`);
      lines.push(`          meta["codeBundleBytes"] = os.path.getsize(bundle_path)`);
      lines.push(`          with open("/tmp/apkscan/meta.json", "w") as f:`);
      lines.push(`              json.dump(meta, f, indent=2)`);
      lines.push(``);
      lines.push(`          if not enabled_flag or not api_key:`);
      lines.push(`              vt_res = {`);
      lines.push(`                  "enabled": True,`);
      lines.push(`                  "status": "SKIPPED",`);
      lines.push(`                  "mode": mode,`);
      lines.push(`                  "items": [],`);
      lines.push(`                  "note": "未在仓库 Secrets 中配置 VT_API_KEY（或手动关闭），已跳过 VirusTotal 上传，不影响 Defender 与 ClamAV 扫描。"`);
      lines.push(`              }`);
      lines.push(`          else:`);
      lines.push(`              items = []`);
      lines.push(`              try:`);
      lines.push(`                  # 1. 先按整包 SHA-256 查询 VirusTotal 已有记录（无需上传 900MB）`);
      lines.push(`                  r_full = requests.get(f"https://www.virustotal.com/api/v3/files/{meta['sha256']}", headers=headers, timeout=30)`);
      lines.push(`                  if r_full.status_code == 200:`);
      lines.push(`                      items.append(parse_stats(r_full.json()["data"]["attributes"]["last_analysis_stats"], "完整 APK（SHA-256 哈希查询）", meta["sha256"], meta["sizeBytes"], "命中已有记录"))`);
      lines.push(`                  # 2. 按所选策略上传可执行核心代码`);
      lines.push(`                  if mode == "bundle":`);
      lines.push(`                      items.append(vt_check_or_upload(bundle_path, "APK 核心代码审计包（全部 dex + so + Manifest）"))`);
      lines.push(`                  else:`);
      lines.push(`                      extracted_bins.sort(key=lambda x: (0 if x[0].endswith(".dex") else 1, -x[2]))`);
      lines.push(`                      for name, fpath, _ in extracted_bins[:6]:`);
      lines.push(`                          if os.path.exists(fpath):`);
      lines.push(`                              items.append(vt_check_or_upload(fpath, name))`);
      lines.push(`                              time.sleep(16)`);
      lines.push(`                  any_threat = any(x["status"] == "THREAT_DETECTED" for x in items)`);
      lines.push(`                  vt_res = {`);
      lines.push(`                      "enabled": True,`);
      lines.push(`                      "status": "THREAT_DETECTED" if any_threat else "CLEAN",`);
      lines.push(`                      "mode": mode,`);
      lines.push(`                      "items": items,`);
      lines.push(`                      "note": f"已完成 {len(items)} 项 VirusTotal 70+ 引擎核验。"`);
      lines.push(`                  }`);
      lines.push(`              except Exception as exc:`);
      lines.push(`                  vt_res = {"enabled": True, "status": "ERROR", "mode": mode, "items": items, "note": f"VirusTotal API 调用异常: {exc}"}`);
      lines.push(`          with open("/tmp/apkscan/virustotal.json", "w") as f:`);
      lines.push(`              json.dump(vt_res, f, indent=2, ensure_ascii=False)`);
      lines.push(`          PYEOF`);
      lines.push(``);
    }

    lines.push(`      - name: '汇总 Linux 侧扫描数据'`);
    lines.push(`        run: |`);
    lines.push(`          python3 - << 'PYEOF'`);
    lines.push(`          import json, os`);
    lines.push(`          def load(p, default):`);
    lines.push(`              return json.load(open(p)) if os.path.exists(p) else default`);
    lines.push(`          payload = {`);
    lines.push(`              "meta": load("/tmp/apkscan/meta.json", {}),`);
    lines.push(`              "audit": load("/tmp/apkscan/audit.json", {}),`);
    lines.push(`              "clamav": load("/tmp/apkscan/clamav.json", {"enabled": False, "status": "SKIPPED", "engineVersion": "-", "scannedFiles": 0, "durationSec": 0, "threats": []}),`);
    lines.push(`              "virustotal": load("/tmp/apkscan/virustotal.json", {"enabled": False, "status": "SKIPPED", "mode": "${config.vtMode}", "items": []}),`);
    lines.push(`          }`);
    lines.push(`          with open("linux-result.json", "w") as f:`);
    lines.push(`              json.dump(payload, f, indent=2, ensure_ascii=False)`);
    lines.push(`          PYEOF`);
    lines.push(``);
    lines.push(`      - name: '上传 Linux 扫描中间结果'`);
    lines.push(`        uses: actions/upload-artifact@v4`);
    lines.push(`        with:`);
    lines.push(`          name: linux-result`);
    lines.push(`          path: linux-result.json`);
    lines.push(`          retention-days: 1`);
    lines.push(``);
  }

  // ---------------------------------------------------------------------------
  // JOB 3: Publish Unified Report (Summary + HTML/JSON Artifact + Repo Commit)
  // ---------------------------------------------------------------------------
  lines.push(`  # ---------------------------------------------------------------------------`);
  lines.push(`  # 任务 3: 合并全部引擎结果并发布报告（Actions 摘要 + HTML 附件 + 仓库公示）`);
  lines.push(`  # ---------------------------------------------------------------------------`);
  lines.push(`  publish_report:`);
  lines.push(`    name: '生成并发布权威查毒报告'`);
  lines.push(`    runs-on: ubuntu-latest`);
  lines.push(`    needs: [${needsJobs.join(', ')}]`);
  lines.push(`    if: always()`);
  lines.push(`    steps:`);
  if (config.outputs.commitToRepo) {
    lines.push(`      - name: '检出仓库代码（用于提交可分享的 Markdown 报告）'`);
    lines.push(`        uses: actions/checkout@v4`);
    lines.push(``);
  }
  lines.push(`      - name: '下载各引擎扫描中间产物'`);
  lines.push(`        uses: actions/download-artifact@v4`);
  lines.push(`        with:`);
  lines.push(`          path: raw-results`);
  lines.push(``);
  lines.push(`      - name: '合成统一 JSON / Markdown / HTML 查毒报告'`);
  lines.push(`        env:`);
  lines.push(`          APK_NAME: \${{ inputs.apk_name }}`);
  lines.push(`          VERSION_LABEL: \${{ inputs.version_label }}`);
  lines.push(`          DRIVE_FILE_ID: \${{ inputs.drive_file_id }}`);
  lines.push(`          RUN_URL: \${{ github.server_url }}/\${{ github.repository }}/actions/runs/\${{ github.run_id }}`);
  lines.push(`          WRITE_SUMMARY: '${config.outputs.stepSummary ? 'true' : 'false'}'`);
  lines.push(`          REPORT_DIR: '${reportDir}'`);
  lines.push(`        run: |`);
  lines.push(`          python3 - << 'PYEOF'`);
  lines.push(`          import datetime, html, json, os`);
  lines.push(``);
  lines.push(`          def load_json(path, fallback):`);
  lines.push(`              return json.load(open(path, encoding="utf-8-sig")) if os.path.exists(path) else fallback`);
  lines.push(``);
  lines.push(`          defender = load_json("raw-results/defender-result/defender-result.json", {"enabled": False, "status": "SKIPPED", "engineVersion": "-", "signatureVersion": "-", "durationSec": 0, "threats": [], "note": "未启用"})`);
  lines.push(`          linux = load_json("raw-results/linux-result/linux-result.json", {})`);
  lines.push(`          meta = linux.get("meta", {})`);
  lines.push(`          audit = linux.get("audit", {})`);
  lines.push(`          clamav = linux.get("clamav", {"enabled": False, "status": "SKIPPED", "engineVersion": "-", "scannedFiles": 0, "durationSec": 0, "threats": [], "note": "未启用"})`);
  lines.push(`          vt = linux.get("virustotal", {"enabled": False, "status": "SKIPPED", "mode": "${config.vtMode}", "items": [], "note": "未启用"})`);
  lines.push(``);
  lines.push(`          statuses = [x["status"] for x in (defender, clamav, vt) if x.get("enabled")]`);
  lines.push(`          if "THREAT_DETECTED" in statuses:`);
  lines.push(`              overall = "THREAT_DETECTED"`);
  lines.push(`              overall_zh = "发现风险项，请勿分发"`);
  lines.push(`          elif "ERROR" in statuses or "SKIPPED" in statuses:`);
  lines.push(`              overall = "PARTIAL_WARNING"`);
  lines.push(`              overall_zh = "已完成扫描（部分引擎跳过或需关注）"`);
  lines.push(`          else:`);
  lines.push(`              overall = "CLEAN"`);
  lines.push(`              overall_zh = "全部启用引擎检测通过（0 威胁）"`);
  lines.push(``);
  lines.push(`          now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")`);
  lines.push(`          date_slug = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M")`);
  lines.push(`          size_mb = round(meta.get("sizeBytes", 0) / (1024 * 1024), 2)`);
  lines.push(``);
  lines.push(`          report = {`);
  lines.push(`              "generatedAt": now_utc,`);
  lines.push(`              "workflowRunUrl": os.environ["RUN_URL"],`);
  lines.push(`              "overallStatus": overall,`);
  lines.push(`              "apk": {`);
  lines.push(`                  "fileName": os.environ["APK_NAME"],`);
  lines.push(`                  "versionLabel": os.environ["VERSION_LABEL"],`);
  lines.push(`                  "driveFileId": os.environ["DRIVE_FILE_ID"],`);
  lines.push(`                  "sizeBytes": meta.get("sizeBytes", 0),`);
  lines.push(`                  "sha256": meta.get("sha256", "-"),`);
  lines.push(`                  "md5": meta.get("md5", "-"),`);
  lines.push(`                  "packageName": audit.get("packageName", "-"),`);
  lines.push(`                  "androidVersionName": audit.get("androidVersionName", "-"),`);
  lines.push(`                  "androidVersionCode": audit.get("androidVersionCode", "-"),`);
  lines.push(`                  "minSdk": audit.get("minSdk", "-"),`);
  lines.push(`                  "targetSdk": audit.get("targetSdk", "-"),`);
  lines.push(`                  "dexCount": meta.get("dexCount", 0),`);
  lines.push(`                  "soCount": meta.get("soCount", 0),`);
  lines.push(`                  "totalEntries": meta.get("totalEntries", 0),`);
  lines.push(`                  "codeBundleBytes": meta.get("codeBundleBytes", 0),`);
  lines.push(`                  "certOwner": audit.get("certOwner", "-"),`);
  lines.push(`                  "certSha256": audit.get("certSha256", "-"),`);
  lines.push(`                  "permissions": audit.get("permissions", []),`);
  lines.push(`              },`);
  lines.push(`              "defender": defender,`);
  lines.push(`              "clamav": clamav,`);
  lines.push(`              "virustotal": vt,`);
  lines.push(`          }`);
  lines.push(``);
  lines.push(`          os.makedirs("dist-report", exist_ok=True)`);
  lines.push(`          with open("dist-report/scan-report.json", "w", encoding="utf-8") as f:`);
  lines.push(`              json.dump(report, f, indent=2, ensure_ascii=False)`);
  lines.push(``);
  lines.push(`          vt_rows = []`);
  lines.push(`          for it in vt.get("items", []):`);
  lines.push(`              total_eng = it["malicious"] + it["suspicious"] + it["harmless"] + it["undetected"]`);
  lines.push(`              vt_rows.append(f"| {it['target']} | {it['malicious']} / {total_eng} | [查看 VirusTotal 官方报告]({it['permalink']}) |")`);
  lines.push(`          vt_md = "\\n".join(vt_rows) if vt_rows else f"| - | - | {vt.get('note', '未上传')} |"`);
  lines.push(``);
  lines.push(`          md = f"""# APK 云端多引擎安全查毒报告`);
  lines.push(``);
  lines.push(`**最终结论**：{overall_zh}  `);
  lines.push(`**检测时间**：{now_utc}  `);
  lines.push(`**流水线溯源**：[GitHub Actions 原始运行日志]({report['workflowRunUrl']})`);
  lines.push(``);
  lines.push(`## 1. APK 文件与完整性校验`);
  lines.push(``);
  lines.push(`| 项目 | 数值 |`);
  lines.push(`| :--- | :--- |`);
  lines.push(`| 文件名 / 版本 | \`{report['apk']['fileName']}\` ({report['apk']['versionLabel']}) |`);
  lines.push(`| 文件体积 | {size_mb} MB ({report['apk']['sizeBytes']} Bytes) |`);
  lines.push(`| SHA-256（防篡改校验） | \`{report['apk']['sha256']}\` |`);
  lines.push(`| MD5 | \`{report['apk']['md5']}\` |`);
  lines.push(`| Android 包名 | \`{report['apk']['packageName']}\` (Target SDK {report['apk']['targetSdk']}) |`);
  lines.push(`| 签名证书 SHA-256 | \`{report['apk']['certSha256']}\` |`);
  lines.push(`| 代码结构 | {report['apk']['dexCount']} 个 DEX / {report['apk']['soCount']} 个原生 SO / 共 {report['apk']['totalEntries']} 项文件 |`);
  lines.push(``);
  lines.push(`## 2. 权威杀毒引擎检测结果`);
  lines.push(``);
  lines.push(`| 引擎 | 状态 | 版本 / 特征库 | 说明 |`);
  lines.push(`| :--- | :--- | :--- | :--- |`);
  lines.push(`| Microsoft Defender | **{defender['status']}** | {defender.get('engineVersion','-')} / {defender.get('signatureVersion','-')} | {defender.get('note','-')} |`);
  lines.push(`| ClamAV (Linux) | **{clamav['status']}** | {clamav.get('engineVersion','-')} | {clamav.get('note','-')} |`);
  lines.push(`| VirusTotal (70+ 引擎) | **{vt['status']}** | API v3 ({vt.get('mode','bundle')}) | {vt.get('note','-')} |`);
  lines.push(``);
  lines.push(`### VirusTotal 详细检测链接`);
  lines.push(``);
  lines.push(`| 检测目标 | 报毒数 / 总引擎数 | 官方复核链接 |`);
  lines.push(`| :--- | :--- | :--- |`);
  lines.push(`{vt_md}`);
  lines.push(``);
  lines.push(`## 3. 声明权限列表（共 {len(report['apk']['permissions'])} 项）`);
  lines.push(``);
  lines.push(`""" + ("\\n".join([f"- \`{p}\`" for p in report["apk"]["permissions"]]) or "- 未检测到特殊声明权限")`);
  lines.push(``);
  lines.push(`          with open("dist-report/scan-report.md", "w", encoding="utf-8") as f:`);
  lines.push(`              f.write(md)`);
  lines.push(``);
  lines.push(`          if os.environ.get("WRITE_SUMMARY") == "true" and os.environ.get("GITHUB_STEP_SUMMARY"):`);
  lines.push(`              with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as sf:`);
  lines.push(`                  sf.write(md)`);
  lines.push(``);
  lines.push(`          # 生成独立可分享 HTML 报告`);
  lines.push(`          badge_color = "#15803d" if overall == "CLEAN" else ("#b91c1c" if overall == "THREAT_DETECTED" else "#b45309")`);
  lines.push(`          html_doc = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>APK 查毒报告 - {html.escape(report['apk']['fileName'])}</title><style>body{{font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px;line-height:1.6}}.wrap{{max-width:860px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px}}h1{{margin:0 0 8px;font-size:22px}}.verdict{{display:inline-block;font-weight:700;color:{badge_color};margin:6px 0 18px}}table{{width:100%;border-collapse:collapse;margin:14px 0 24px;font-size:14px}}th,td{{border-bottom:1px solid #e2e8f0;padding:10px 8px;text-align:left;vertical-align:top}}code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;word-break:break-all;background:#f1f5f9;padding:2px 5px;border-radius:4px}}</style></head><body><div class="wrap"><h1>APK 云端多引擎安全查毒报告</h1><div class="verdict">{html.escape(overall_zh)}</div><p style="color:#475569;font-size:13px">生成时间：{html.escape(now_utc)} · <a href="{html.escape(report['workflowRunUrl'])}">GitHub Actions 原始记录</a></p><h3>1. APK 完整性信息</h3><table><tr><th>文件名</th><td><code>{html.escape(report['apk']['fileName'])}</code> ({html.escape(report['apk']['versionLabel'])})</td></tr><tr><th>体积</th><td>{size_mb} MB</td></tr><tr><th>SHA-256</th><td><code>{html.escape(report['apk']['sha256'])}</code></td></tr><tr><th>包名</th><td><code>{html.escape(report['apk']['packageName'])}</code></td></tr><tr><th>签名指纹</th><td><code>{html.escape(report['apk']['certSha256'])}</code></td></tr></table><h3>2. 三方引擎结果</h3><table><tr><th>引擎</th><th>结论</th><th>详情</th></tr><tr><td>Microsoft Defender</td><td><b>{html.escape(defender['status'])}</b></td><td>{html.escape(defender.get('note','-'))}</td></tr><tr><td>ClamAV</td><td><b>{html.escape(clamav['status'])}</b></td><td>{html.escape(clamav.get('note','-'))}</td></tr><tr><td>VirusTotal</td><td><b>{html.escape(vt['status'])}</b></td><td>{html.escape(vt.get('note','-'))}</td></tr></table></div></body></html>"""`);
  lines.push(`          with open("dist-report/scan-report.html", "w", encoding="utf-8") as f:`);
  lines.push(`              f.write(html_doc)`);
  lines.push(``);
  if (config.outputs.commitToRepo) {
    lines.push(`          rdir = os.environ["REPORT_DIR"]`);
    lines.push(`          os.makedirs(rdir, exist_ok=True)`);
    lines.push(`          with open(os.path.join(rdir, "latest-scan-report.md"), "w", encoding="utf-8") as f:`);
    lines.push(`              f.write(md)`);
    lines.push(`          with open(os.path.join(rdir, f"scan-{date_slug}.md"), "w", encoding="utf-8") as f:`);
    lines.push(`              f.write(md)`);
  }
  lines.push(`          PYEOF`);
  lines.push(``);

  if (config.outputs.htmlArtifact) {
    lines.push(`      - name: '打包上传 HTML / JSON / Markdown 查毒报告（保留 90 天）'`);
    lines.push(`        uses: actions/upload-artifact@v4`);
    lines.push(`        with:`);
    lines.push(`          name: apk-security-report`);
    lines.push(`          path: dist-report/`);
    lines.push(`          retention-days: 90`);
    lines.push(``);
  }

  if (config.outputs.commitToRepo) {
    lines.push(`      - name: '自动提交最新 Markdown 报告到仓库（方便直接发链接给玩家）'`);
    lines.push(`        run: |`);
    lines.push(`          git config user.name "github-actions[bot]"`);
    lines.push(`          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"`);
    lines.push(`          git add "${reportDir}/"`);
    lines.push(`          git diff --staged --quiet || git commit -m "chore(security): 更新 APK 查毒报告 (\${{ inputs.version_label }})"`);
    lines.push(`          git push`);
    lines.push(``);
  }

  if (config.failOnThreat) {
    lines.push(`      - name: '存在威胁时标记流水线失败（报告已先发布）'`);
    lines.push(`        run: |`);
    lines.push(`          python3 -c "import json,sys; d=json.load(open('dist-report/scan-report.json')); sys.exit(1 if d['overallStatus']=='THREAT_DETECTED' else 0)"`);
  }

  return lines.join('\n') + '\n';
}
