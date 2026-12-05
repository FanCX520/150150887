export type VtUploadMode = 'bundle' | 'per_file';

export type ActiveTab = 'workspace' | 'guide' | 'report';

export interface PipelineConfig {
  driveInput: string;
  driveFileId: string;
  apkFileName: string;
  versionLabel: string;
  workflowName: string;
  workflowFilePath: string;
  engines: {
    defender: boolean;
    clamav: boolean;
    virustotal: boolean;
    apkAudit: boolean;
  };
  vtMode: VtUploadMode;
  outputs: {
    stepSummary: boolean;
    htmlArtifact: boolean;
    commitToRepo: boolean;
  };
  reportDir: string;
  failOnThreat: boolean;
}

export interface DriveParseResult {
  fileId: string;
  valid: boolean;
  reason?: string;
}

export type EngineVerdict = 'CLEAN' | 'THREAT_DETECTED' | 'SKIPPED' | 'ERROR';

export interface VtItemResult {
  target: string;
  sha256: string;
  sizeBytes: number;
  status: EngineVerdict;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  permalink: string;
  note?: string;
}

export interface ScanReportData {
  isPreview?: boolean;
  generatedAt: string;
  workflowRunUrl?: string;
  apk: {
    fileName: string;
    versionLabel: string;
    driveFileId: string;
    sizeBytes: number;
    sha256: string;
    md5: string;
    packageName: string;
    androidVersionName: string;
    androidVersionCode: string;
    minSdk: string;
    targetSdk: string;
    dexCount: number;
    soCount: number;
    totalEntries: number;
    codeBundleBytes: number;
    certOwner: string;
    certSha256: string;
    permissions: string[];
  };
  overallStatus: 'CLEAN' | 'THREAT_DETECTED' | 'PARTIAL_WARNING';
  defender: {
    enabled: boolean;
    status: EngineVerdict;
    engineVersion: string;
    signatureVersion: string;
    durationSec: number;
    threats: string[];
    note?: string;
  };
  clamav: {
    enabled: boolean;
    status: EngineVerdict;
    engineVersion: string;
    scannedFiles: number;
    durationSec: number;
    threats: string[];
    note?: string;
  };
  virustotal: {
    enabled: boolean;
    status: EngineVerdict;
    mode: VtUploadMode;
    items: VtItemResult[];
    note?: string;
  };
}
