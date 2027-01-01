import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import * as webpush from 'web-push';
import { WebSocketServer, WebSocket } from 'ws';

const { Pool } = pg;
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10mb' }));

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const DATABASE_URL = (process.env.DATABASE_URL || '').trim();
const isNeon = Boolean(DATABASE_URL);
const DB_FILE = path.join(__dirname, 'activity-db.json');

const MANAGEMENT_ROLES = ['president', 'vice_president', 'teacher'];
const ALLOWED_ROLES = ['president', 'vice_president', 'teacher', 'officer', 'broadcast_member', 'student', 'member'];
const normalizeSystemBranch = (raw) =>
  raw === 'system' ? 'system' : raw === 'clinic' ? 'clinic' : 'activity';
const isSecondaryBranch = (branch) => branch === 'system' || branch === 'clinic';
const BRANCH_LABELS = {
  activity: 'فرع النشاط الطلابي',
  system: 'فرع النظام',
  clinic: 'العيادة الصحية',
};
const SYSTEM_BRANCH_ALLOWED_PATH_RE =
  /^\/api\/(?:auth\/me|dashboard\/overview|users(?:\/(?:bulk-active|\d+))?|settings|system-duty-schedule|audit-logs|directives(?:\/\d+(?:\/ack)?)?|chat(?:\/(?:state|messages(?:\/\d+)?|clear|mute|settings|read))?|groups(?:\/(?:auto-divide|\d+(?:\/(?:assign-student|remove-student|missions(?:\/\d+)?|chat(?:\/\d+)?))?))?)\/?$/;
const CLINIC_BRANCH_ALLOWED_PATH_RE =
  /^\/api\/(?:auth\/me|dashboard\/overview|users(?:\/(?:bulk-active|\d+))?|settings|audit-logs|directives(?:\/\d+(?:\/ack)?)?|submissions(?:\/\d+)?|complaints(?:\/\d+)?|chat(?:\/(?:state|messages(?:\/\d+)?|clear|mute|settings|read))?|groups(?:\/(?:auto-divide|\d+(?:\/(?:assign-student|remove-student|missions(?:\/\d+)?|chat(?:\/\d+)?))?))?)\/?$/;
const DEFAULT_UNIT_DEFINITIONS = [
  { key: 'command', label: 'القيادة العليا' },
  { key: 'officers', label: 'الضباط' },
  { key: 'activity_1', label: 'نشاط 1' },
  { key: 'activity_2', label: 'نشاط 2' },
  { key: 'broadcast', label: 'لجنة الإذاعة المدرسية' },
  { key: 'general', label: 'النشاط العام' },
  { key: 'exempt', label: 'مستثنى' },
];
const DEFAULT_ROLE_DEFINITIONS = [
  { key: 'president', label: 'رئيس النشاط', isManagement: true },
  { key: 'vice_president', label: 'نائب رئيس النشاط', isManagement: true },
  { key: 'teacher', label: 'المعلم / المشرف', isManagement: true },
  { key: 'officer', label: 'ضابط', isManagement: false },
  { key: 'broadcast_member', label: 'فرد (إذاعة مدرسية)', isManagement: false },
  { key: 'student', label: 'طالب', isManagement: false },
  { key: 'member', label: 'فرد', isManagement: false },
];
const ALL_PERMISSIONS = [
  'manage_directory',
  'manage_broadcasts',
  'manage_broadcast_teams',
  'manage_broadcast_attendance',
  'manage_activities',
  'manage_reports',
  'manage_groups',
  'manage_duty_schedule',
  'manage_duty_locations',
  'manage_discipline',
  'manage_warnings',
  'view_monitoring',
  'view_leaderboard',
  'award_badges',
  'manage_certificates',
  'manage_wheel',
  'review_submissions',
  'review_achievements',
  'review_complaints',
  'issue_directives',
  'moderate_chat',
  'view_audit_logs',
  'manage_settings',
];
const DEFAULT_ROLE_PERMISSIONS = {
  president: [...ALL_PERMISSIONS],
  vice_president: [...ALL_PERMISSIONS],
  teacher: ['view_audit_logs'],
  officer: [],
  broadcast_member: [],
  student: [],
  member: [],
};
const EXEMPT_ALLOWED_ROLES = ['student', 'teacher'];
const EXEMPT_PERMISSIONS = [
  'manage_reports',
  'manage_broadcasts',
  'manage_broadcast_teams',
  'manage_broadcast_attendance',
];
const SYSTEM_BRANCH_PERMISSIONS = [
  'manage_directory',
  'manage_groups',
  'manage_duty_schedule',
  'manage_duty_locations',
  'issue_directives',
  'moderate_chat',
  'view_audit_logs',
];
const CLINIC_BRANCH_PERMISSIONS = [
  'manage_directory',
  'manage_groups',
  'review_achievements',
  'review_complaints',
  'issue_directives',
  'moderate_chat',
  'view_audit_logs',
];
const getLocalDirectivesKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  if (b === 'system') return 'systemDirectives';
  if (b === 'clinic') return 'clinicDirectives';
  return 'directives';
};
const getPgDirectivesTable = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  if (b === 'system') return 'system_directives';
  if (b === 'clinic') return 'clinic_directives';
  return 'directives';
};

const isMgmt = (role, settings) => {
  if (role === 'president') return true;
  if (settings && Array.isArray(settings.roleDefinitions) && settings.roleDefinitions.length > 0) {
    const found = settings.roleDefinitions.find((r) => r.key === role);
    if (found) return Boolean(found.isManagement);
  }
  return MANAGEMENT_ROLES.includes(role);
};
const isExemptUnit = (user) => Boolean(user && user.unit === 'exempt');
const isBroadcastRestrictedMember = (user, settings) => {
  if (!user) return false;
  if (user.unit === 'broadcast' || user.role === 'broadcast_member') return true;
  const roleDef = settings?.roleDefinitions?.find((r) => r.key === user.role);
  const unitDef = settings?.unitDefinitions?.find((u) => u.key === user.unit);
  if (user.role && user.role !== 'president' && roleDef && /إذاع[ةه]/.test(String(roleDef.label || ''))) return true;
  if (user.unit && unitDef && /إذاع[ةه]/.test(String(unitDef.label || ''))) return true;
  return false;
};
const isSupremePresident = (user) => Boolean(user && user.username === 'president');
const isBranchPresident = (user) =>
  Boolean(user && !isExemptUnit(user) && (isSupremePresident(user) || user.role === 'president' || user.role === 'vice_president'));
const canViewAuditLogs = (user) =>
  Boolean(user && !isExemptUnit(user) && (isSupremePresident(user) || hasPerm(user, 'view_audit_logs')));
const canManageWarnings = (user) =>
  Boolean(user && !isExemptUnit(user) && (isSupremePresident(user) || hasPerm(user, 'manage_warnings')));
const canModerateChat = (user) => hasPerm(user, 'moderate_chat');
const canManageDutySchedule = (user, settings) =>
  Boolean(user && (isSupremePresident(user) || isBranchPresident(user) || isMgmt(user.role, settings) || hasPerm(user, 'manage_duty_schedule')));
const canManageDutyLocations = (user) =>
  Boolean(user && (isBranchPresident(user) || hasPerm(user, 'manage_duty_locations')));
const canReviewAchievements = (user) =>
  Boolean(user && (hasPerm(user, 'review_achievements') || hasPerm(user, 'review_submissions')));
const canReviewComplaints = (user) =>
  Boolean(user && (hasPerm(user, 'review_complaints') || hasPerm(user, 'review_submissions')));
const canAccessClinicSubmissions = (user) =>
  canReviewAchievements(user) || canReviewComplaints(user);
const canManageSystemSettings = (user, settings) => {
  if (!user) return false;
  if (isExemptUnit(user)) return false;
  if (isSupremePresident(user) || isMgmt(user.role, settings)) return true;
  const perms = Array.isArray(user.permissions)
    ? user.permissions
    : DEFAULT_ROLE_PERMISSIONS[user.role] || [];
  return (
    ALL_PERMISSIONS.every((p) => perms.includes(p)) ||
    perms.includes('manage_settings') ||
    perms.includes('manage_broadcasts') ||
    perms.includes('manage_reports') ||
    perms.includes('manage_directory') ||
    perms.includes('manage_certificates')
  );
};
const DEFAULT_SYSTEM_SETTINGS = {
  schoolName: 'مدرسة الحديبية المتوسطة',
  defaultDepartmentName: 'النشاط الطلابي',
  defaultPrincipalName: '',
  defaultBroadcastTime: '07:15',
  broadcastDepartments: ['النشاط الطلابي', 'التوجيه الصحي', 'التوجيه الطلابي', 'الأمن والسلامة'],
  reportDepartments: ['النشاط الطلابي', 'التوجيه الصحي', 'التوجيه الطلابي', 'شؤون الطلاب'],
  reportExecutors: [
    'الأستاذ \\ إبراهيم الغامدي',
    'الأستاذ \\ إبراهيم الغامدي والتوجيه الصحي',
    'الأستاذ \\ إبراهيم الغامدي والنشاط الطلابي',
    'الأستاذ \\ إبراهيم الغامدي والنظام',
    'التوجيه الطلابي (المعلمون / يحي اليحياوي , زيد الزبيدي , ماجد الاحمدي )',
    'وكيل شؤون الطلاب \\ معروف الزهراني',
  ],
  reportJobTitles: [
    'المعلم',
    'رائد النشاط',
    'مدير المدرسة',
    'وكيل المدرسة',
    'وكيل شؤون الطلاب',
    'الموجه الطلابي',
    'رئيس النشاط الطلابي',
  ],
  certificateTypes: [
    'شهادة شكر وتقدير',
    'شهادة تفوق وتميز',
    'شهادة مشاركة وإبداع',
    'شهادة مبادرة وانضباط',
  ],
  initiativeCategories: [
    'تطوعية',
    'بيئية',
    'ثقافية وعلمية',
    'اجتماعية ووطنية',
    'صحية ورياضية',
    'إذاعية وتوعوية',
  ],
  activityCategories: [
    'ثقافي وأدبي',
    'علمي وابتكار',
    'رياضي',
    'تطوعي واجتماعي',
    'إذاعي وإعلامي',
  ],
  dutyLocations: [
    'البوابة الرئيسية',
    'الساحة الداخلية',
    'الممرات',
    'المقصف',
    'المصلى',
    'فناء المدرسة',
    'الدرج',
  ],
  unitDefinitions: DEFAULT_UNIT_DEFINITIONS.map((u) => ({ ...u })),
  roleDefinitions: DEFAULT_ROLE_DEFINITIONS.map((r) => ({ ...r })),
  broadcastAchievementPoints: 5,
  organizationAchievementPoints: 3,
  customAchievementPoints: 5,
  initiativeDefaultPoints: 5,
  broadcastAbsencePenalty: 3,
  updatedAt: new Date(0).toISOString(),
  updatedByName: '',
};
const sanitizeSettingsList = (input, fallback) => {
  if (!Array.isArray(input)) return [...fallback];
  const seen = new Set();
  const clean = [];
  for (const item of input) {
    const val = String(item || '').trim().slice(0, 140);
    if (val && !seen.has(val)) {
      seen.add(val);
      clean.push(val);
    }
  }
  return clean.length > 0 ? clean.slice(0, 50) : [...fallback];
};
const sanitizePointsValue = (val, fallback) => {
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(0, Math.min(100, Math.round(num)));
};
const sanitizeUnitDefinitions = (input) => {
  if (!Array.isArray(input) || input.length === 0) {
    return DEFAULT_UNIT_DEFINITIONS.map((u) => ({ ...u }));
  }
  const seenKeys = new Set();
  const clean = [];
  for (const raw of input) {
    if (!raw || typeof raw !== 'object') continue;
    const key = String(raw.key || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_]/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 48);
    const label = String(raw.label || '').trim().slice(0, 64);
    if (!key || key === 'all' || !label || seenKeys.has(key)) continue;
    seenKeys.add(key);
    clean.push({ key, label });
  }
  for (const anchorKey of ['command', 'exempt']) {
    if (!seenKeys.has(anchorKey)) {
      const def = DEFAULT_UNIT_DEFINITIONS.find((u) => u.key === anchorKey);
      if (def) clean.push({ ...def });
      seenKeys.add(anchorKey);
    }
  }
  return clean.length > 0 ? clean.slice(0, 40) : DEFAULT_UNIT_DEFINITIONS.map((u) => ({ ...u }));
};
const sanitizeRoleDefinitions = (input) => {
  if (!Array.isArray(input) || input.length === 0) {
    return DEFAULT_ROLE_DEFINITIONS.map((r) => ({ ...r }));
  }
  const seenKeys = new Set();
  const clean = [];
  for (const raw of input) {
    if (!raw || typeof raw !== 'object') continue;
    const key = String(raw.key || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_]/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 48);
    const label = String(raw.label || '').trim().slice(0, 64);
    if (!key || !label || seenKeys.has(key)) continue;
    seenKeys.add(key);
    clean.push({
      key,
      label,
      isManagement: key === 'president' ? true : Boolean(raw.isManagement),
    });
  }
  if (!seenKeys.has('president')) {
    const def = DEFAULT_ROLE_DEFINITIONS.find((r) => r.key === 'president');
    if (def) clean.push({ ...def });
    seenKeys.add('president');
  }
  if (!clean.some((r) => !r.isManagement) && !seenKeys.has('student')) {
    clean.unshift({ key: 'student', label: 'طالب', isManagement: false });
  }
  return clean.length > 0 ? clean.slice(0, 40) : DEFAULT_ROLE_DEFINITIONS.map((r) => ({ ...r }));
};
const normalizeSystemSettings = (raw) => {
  const src = raw && typeof raw === 'object' ? raw : {};
  const rawTime = String(src.defaultBroadcastTime || '').trim();
  return {
    schoolName: String(src.schoolName || '').trim().slice(0, 120) || DEFAULT_SYSTEM_SETTINGS.schoolName,
    defaultDepartmentName: String(src.defaultDepartmentName || '').trim().slice(0, 120) || DEFAULT_SYSTEM_SETTINGS.defaultDepartmentName,
    defaultPrincipalName: String(src.defaultPrincipalName || '').trim().slice(0, 120),
    defaultBroadcastTime: /^\d{2}:\d{2}$/.test(rawTime) ? rawTime : DEFAULT_SYSTEM_SETTINGS.defaultBroadcastTime,
    broadcastDepartments: sanitizeSettingsList(src.broadcastDepartments, DEFAULT_SYSTEM_SETTINGS.broadcastDepartments),
    reportDepartments: sanitizeSettingsList(src.reportDepartments, DEFAULT_SYSTEM_SETTINGS.reportDepartments),
    reportExecutors: sanitizeSettingsList(src.reportExecutors, DEFAULT_SYSTEM_SETTINGS.reportExecutors),
    reportJobTitles: sanitizeSettingsList(src.reportJobTitles, DEFAULT_SYSTEM_SETTINGS.reportJobTitles),
    certificateTypes: sanitizeSettingsList(src.certificateTypes, DEFAULT_SYSTEM_SETTINGS.certificateTypes),
    initiativeCategories: sanitizeSettingsList(src.initiativeCategories, DEFAULT_SYSTEM_SETTINGS.initiativeCategories),
    activityCategories: sanitizeSettingsList(src.activityCategories, DEFAULT_SYSTEM_SETTINGS.activityCategories),
    dutyLocations: sanitizeSettingsList(src.dutyLocations, DEFAULT_SYSTEM_SETTINGS.dutyLocations),
    unitDefinitions: sanitizeUnitDefinitions(src.unitDefinitions),
    roleDefinitions: sanitizeRoleDefinitions(src.roleDefinitions),
    broadcastAchievementPoints: sanitizePointsValue(src.broadcastAchievementPoints, DEFAULT_SYSTEM_SETTINGS.broadcastAchievementPoints),
    organizationAchievementPoints: sanitizePointsValue(src.organizationAchievementPoints, DEFAULT_SYSTEM_SETTINGS.organizationAchievementPoints),
    customAchievementPoints: sanitizePointsValue(src.customAchievementPoints, DEFAULT_SYSTEM_SETTINGS.customAchievementPoints),
    initiativeDefaultPoints: sanitizePointsValue(src.initiativeDefaultPoints, DEFAULT_SYSTEM_SETTINGS.initiativeDefaultPoints),
    broadcastAbsencePenalty: sanitizePointsValue(src.broadcastAbsencePenalty, DEFAULT_SYSTEM_SETTINGS.broadcastAbsencePenalty),
    updatedAt: String(src.updatedAt || '') || new Date().toISOString(),
    updatedByName: String(src.updatedByName || '').trim(),
  };
};
const ALLOWED_GROUP_COLORS = ['teal', 'amber', 'navy', 'emerald', 'rose', 'indigo'];
const canManageGroups = (user) => hasPerm(user, 'manage_groups');
const canAccessGroup = (user, group) => {
  if (!user || !group) return false;
  if (isExemptUnit(user)) return false;
  if (canManageGroups(user)) return true;
  const uid = Number(user.id);
  if (!Number.isInteger(uid) || uid <= 0) return false;
  if (group.leaderId === uid) return true;
  return Array.isArray(group.memberIds) && group.memberIds.includes(uid);
};
const CHAT_RETENTION_HOURS = 48;
const CHAT_RETENTION_MS = CHAT_RETENTION_HOURS * 60 * 60 * 1000;
const MAX_CHAT_IMAGE_CHARS = 2_000_000;
const getTomorrowHijriDate = () => {
  const target = new Date(Date.now() + 86_400_000);
  const toEn = (s) =>
    String(s || '')
      .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
      .replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)));
  for (const cal of ['islamic-umalqura', 'islamic-tbla', 'islamic']) {
    try {
      const parts = new Intl.DateTimeFormat(`en-u-ca-${cal}-nu-latn`, {
        timeZone: 'Asia/Riyadh',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
      }).formatToParts(target);
      const y = toEn(parts.find((p) => p.type === 'year')?.value || '');
      const m = toEn(parts.find((p) => p.type === 'month')?.value || '');
      const d = toEn(parts.find((p) => p.type === 'day')?.value || '');
      if (y && m && d && Number(y) > 1300 && Number(y) < 1700) {
        return `${y}/${m.padStart(2, '0')}/${d.padStart(2, '0')}هـ`;
      }
    } catch {
      // try next calendar
    }
  }
  return target.toISOString().slice(0, 10);
};
const getBroadcastDateSortKey = (rawDate) => {
  const clean = String(rawDate || '')
    .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
    .replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)))
    .trim();
  if (!clean) return 0;
  const isoMatch = clean.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (isoMatch && Number(isoMatch[1]) >= 1900) {
    const parsed = new Date(`${clean}T12:00:00Z`);
    if (!Number.isNaN(parsed.getTime())) {
      for (const cal of ['islamic-umalqura', 'islamic-tbla', 'islamic']) {
        try {
          const parts = new Intl.DateTimeFormat(`en-u-ca-${cal}-nu-latn`, {
            timeZone: 'Asia/Riyadh',
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
          }).formatToParts(parsed);
          const y = Number(parts.find((p) => p.type === 'year')?.value || '');
          const m = Number(parts.find((p) => p.type === 'month')?.value || '');
          const d = Number(parts.find((p) => p.type === 'day')?.value || '');
          if (Number.isFinite(y) && y > 1300 && y < 1700 && Number.isFinite(m) && Number.isFinite(d)) {
            return y * 10000 + m * 100 + d;
          }
        } catch {
          // try next calendar
        }
      }
    }
  }
  const m = clean.match(/(\d{4})[\/\-](\d{1,2})[\/\-](\d{1,2})/);
  if (!m) return 0;
  return Number(m[1]) * 10000 + Number(m[2]) * 100 + Number(m[3]);
};
const sortBroadcastsNewestFirst = (items) =>
  [...(Array.isArray(items) ? items : [])].sort((a, b) => {
    const dateDiff = getBroadcastDateSortKey(b.airDate) - getBroadcastDateSortKey(a.airDate);
    if (dateDiff !== 0) return dateDiff;
    const timeDiff = String(b.airTime || '').localeCompare(String(a.airTime || ''));
    if (timeDiff !== 0) return timeDiff;
    return Number(b.id) - Number(a.id);
  });
const hasPerm = (user, perm) => {
  if (!user) return false;
  if (isSupremePresident(user)) return true;
  if (isExemptUnit(user)) return EXEMPT_PERMISSIONS.includes(perm);
  const perms = Array.isArray(user.permissions)
    ? user.permissions
    : DEFAULT_ROLE_PERMISSIONS[user.role] || [];
  return perms.includes(perm);
};
const hasAllSixPerms = (user) => {
  if (!user) return false;
  if (isSupremePresident(user)) return true;
  return ALL_PERMISSIONS.every((p) => hasPerm(user, p));
};
const canAccessDirectoryForBranch = (user, branch = 'activity') => {
  if (!user) return false;
  if (isSupremePresident(user)) return true;
  if (isSecondaryBranch(branch)) return hasPerm(user, 'manage_directory');
  return hasAllSixPerms(user);
};
const sanitizePermissions = (input, branch = 'activity') => {
  if (!Array.isArray(input)) return undefined;
  const allowed =
    branch === 'clinic'
      ? CLINIC_BRANCH_PERMISSIONS
      : branch === 'system'
        ? SYSTEM_BRANCH_PERMISSIONS
        : ALL_PERMISSIONS;
  return Array.from(new Set(input.filter((p) => allowed.includes(p))));
};

const ALLOWED_BADGE_TONES = ['emerald', 'gold', 'sky', 'indigo', 'teal', 'rose'];
const ALLOWED_BADGE_ICONS = ['star', 'heart', 'sparkles', 'mic', 'crown', 'shield', 'book'];
function parseBadgesJson(raw) {
  if (Array.isArray(raw)) return raw;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}
function computeLeaderboard(users, submissions, settings) {
  const approvedCounts = new Map();
  for (const s of submissions || []) {
    if (s.status === 'approved') {
      const sid = Number(s.studentId ?? s.student_id);
      approvedCounts.set(sid, (approvedCounts.get(sid) || 0) + 1);
    }
  }
  const ranked = (users || [])
    .filter(
      (u) =>
        !isMgmt(u.role, settings) &&
        u.unit !== 'exempt' &&
        !isBroadcastRestrictedMember(u, settings) &&
        Boolean(u.isActive ?? u.is_active ?? true)
    )
    .sort((a, b) => {
      const ptsDiff = Number(b.points || 0) - Number(a.points || 0);
      if (ptsDiff !== 0) return ptsDiff;
      const appDiff = (approvedCounts.get(b.id) || 0) - (approvedCounts.get(a.id) || 0);
      if (appDiff !== 0) return appDiff;
      return a.id - b.id;
    });
  return ranked.map((u, idx) => ({
    id: u.id,
    rank: idx + 1,
    fullName: u.fullName ?? u.full_name,
    memberCode: u.memberCode ?? u.member_code,
    role: u.role,
    unit: u.unit,
    gradeOrDept: u.gradeOrDept ?? u.grade_or_dept ?? '',
    points: Number(u.points || 0),
    approvedCount: approvedCounts.get(u.id) || 0,
    badges: parseBadgesJson(u.badges ?? u.badges_json),
  }));
}

// ===== الشهادات — الدوال والمسارات =====
const ALLOWED_CERT_TEMPLATES = [
  'acfms_1', 'acfms_2', 'acfms_3', 'acfms_4',
  'acffs_1', 'acffs_2', 'acffs_3', 'acffs_4',
  'nafis_students', 'nafis_parents', 'nafis_teachers',
];
const normalizeCertTemplate = (val) => {
  const raw = String(val || '').trim();
  if (ALLOWED_CERT_TEMPLATES.includes(raw)) return raw;
  if (raw === 'emerald_gold') return 'acfms_2';
  if (raw === 'royal_navy') return 'nafis_teachers';
  if (raw === 'classic_brass') return 'acfms_4';
  return 'acfms_1';
};
const mapCertificate = (r) => ({
  id: r.id,
  studentId: r.student_id !== undefined ? r.student_id : (r.studentId ?? null),
  recipientName: r.recipient_name || r.recipientName || '',
  gradeOrTitle: r.grade_or_title || r.gradeOrTitle || '',
  certificateType: r.certificate_type || r.certificateType || 'شهادة شكر وتقدير',
  reason: r.reason || '',
  schoolName: r.school_name || r.schoolName || 'مدرسة الحديبية المتوسطة',
  issuerTitle: r.issuer_title || r.issuerTitle || 'رئيس النشاط الطلابي',
  issuerName: r.issuer_name || r.issuerName || '',
  principalName: r.principal_name || r.principalName || '',
  issueDate: r.issue_date || r.issueDate || '',
  templateStyle: normalizeCertTemplate(r.template_style || r.templateStyle),
  createdById: Number(r.created_by_id || r.createdById || 0),
  createdByName: r.created_by_name || r.createdByName || '',
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : (r.createdAt || undefined),
});

function formatBroadcastSegmentSpacing(text) {
  const normalized = String(text ?? '').replace(/\r\n/g, '\n').trim();
  if (!normalized) return '';
  const splitInline = normalized.replace(
    /(الطالب[^\n]*?(?:\.{2,}|\([^\)]*\)|\.|:))[ \t]+([^\n]+)/g,
    '$1\n\n$2'
  );
  const lines = splitInline.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    out.push(lines[i]);
    const hasNextNonEmpty = i + 1 < lines.length && lines[i + 1].trim() !== '';
    if (/الطالب/.test(lines[i]) && hasNextNonEmpty) {
      out.push('');
    }
  }
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trim();
}
function formatBroadcastIntroBlessing(text) {
  const formatted = formatBroadcastSegmentSpacing(text);
  if (!formatted) return '';
  return formatted.replace(
    /على\s+أشرف\s+الأنبياء\s+والمرسلين(?![\s،,.]*سيدنا\s+محمد)/g,
    'على أشرف الأنبياء والمرسلين سيدنا محمد وعلى آله وصحبه أجمعين'
  );
}

function normalizeReportType(val) {
  if (val === 'developed') return 'developed';
  if (val === 'evidence_appendix') return 'evidence_appendix';
  return 'standard';
}

function getReportTypeLimits(reportType) {
  if (reportType === 'developed') return { maxSteps: 8, maxObjectives: 8, maxImages: 2 };
  if (reportType === 'evidence_appendix') return { maxSteps: 0, maxObjectives: 0, maxImages: 6 };
  return { maxSteps: 4, maxObjectives: 4, maxImages: 4 };
}

function buildFallbackReportContent(title, executors, reportType = 'standard') {
  const cleanTitle = String(title || '').trim();
  const cleanExec = String(executors || '').trim() || 'إدارة النشاط الطلابي';
  const t = cleanTitle;

  if (reportType === 'evidence_appendix') {
    return {
      field: 'النشاط الطلابي',
      beneficiaries: 'الطلاب',
      beneficiariesCount: 'جميع الطلاب',
      steps: [],
      objectives: [],
    };
  }

  let field = /كشف|انضباط|وطن|بيئة|تطوع|شراكة|أسر/.test(t) ? 'الاجتماعي والوطني' : 'الثقافي';
  let steps;
  let objectives;

  if (/بركان|براكين|تفاعل|كيمياء|فيزياء|مختبر|تجرب|محلول|علوم|ذرة|كهرباء/.test(t)) {
    field = 'المختبر';
    steps = [
      `1- تجهيز أدوات وتجارب برنامج «${cleanTitle}» داخل المختبر ومراعاة وسائل السلامة بإشراف ${cleanExec}.`,
      `2- شرح المفهوم العلمي لـ«${cleanTitle}» وربطه بالظواهر الواقعية للطلاب.`,
      `3- تنفيذ التطبيق العملي أمام الطلاب وإتاحة الفرصة للمجموعات للمشاركة والملاحظة.`,
      `4- مناقشة النتائج العلمية وتدوين الاستنتاجات وتوثيق التجربة بالشواهد.`,
      `5- تقسيم الطلاب إلى فرق بحثية صغيرة لتسجيل القياسات والمشاهدات بدقة.`,
      `6- مقارنة النتائج بين المجموعات وتصحيح المفاهيم الخاطئة بصورة تفاعلية.`,
      `7- ربط مخرجات التجربة بالتطبيقات الحياتية والمهن العلمية المستقبلية.`,
      `8- إعداد ملخص علمي مبسط وتكريم الفرق المتميزة وحفظ الشواهد في سجل النشاط.`,
    ];
    objectives = [
      `1- فهم واستيعاب المفاهيم والظواهر المرتبطة بـ«${cleanTitle}» بصورة عملية.`,
      `2- تطبيق المنهج العلمي والتعلم بالتجربة والملاحظة المباشرة.`,
      `3- تنمية مهارات التفكير العلمي وطرح التساؤلات لدى الطلاب.`,
      `4- تعزيز العمل الجماعي والفضول العلمي وحب الاستكشاف.`,
      `5- إكساب الطلاب مهارة الالتزام بإجراءات الأمن والسلامة داخل المختبر.`,
      `6- رفع قدرة الطلاب على تحليل البيانات واستخلاص النتائج المنطقية.`,
      `7- تحفيز الطلاب على الابتكار والمشاركة في المسابقات العلمية المدرسية.`,
      `8- توظيف المعرفة العلمية في تفسير الظواهر البيئية واليومية.`,
    ];
  } else if (/قرآن|حديث|صلاة|أخلاق|قيم|سيرة|توعية إسلام|مصلى|رمضان|حج|فقه|عقيدة/.test(t)) {
    field = 'القيمي والإسلامي';
    steps = [
      `1- الإعداد التربوي لبرنامج «${cleanTitle}» وتجهيز المحتوى القيمي بإشراف ${cleanExec}.`,
      `2- افتتاح اللقاء بتلاوة عطرة وتقديم محاور «${cleanTitle}» بأسلوب مؤثر وقريب من الطلاب.`,
      `3- إشراك الطلاب في قراءة النصوص والمواقف التربوية وتطبيقها في السلوك اليومي.`,
      `4- تلخيص الرسائل القيمية وتكريم الطلاب المتميزين وتوثيق التنفيذ.`,
      `5- عرض قصص ونماذج عملية تعكس أثر الالتزام بقيم «${cleanTitle}» في الحياة.`,
      `6- فتح حوار مفتوح مع الطلاب للإجابة عن تساؤلاتهم التربوية والسلوكية.`,
      `7- توزيع بطاقات تذكيرية ومبادرات سلوكية أسبوعية لمتابعة الأثر.`,
      `8- تقييم تفاعل الطلاب ورفع التقرير الختامي مدعوماً بالشواهد المصورة.`,
    ];
    objectives = [
      `1- ترسيخ القيم الإسلامية والأخلاقية المستفادة من «${cleanTitle}» في نفوس الطلاب.`,
      `2- تعزيز الوعي الديني والانضباط السلوكي داخل المدرسة وخارجها.`,
      `3- تنمية الاعتزاز بالهوية الإسلامية والاقتداء بالهدي النبوي.`,
      `4- تشجيع المبادرات الإيجابية والعمل الصالح بين طلاب المدرسة.`,
      `5- بناء بيئة مدرسية قائمة على الاحترام والتعاون والتآخي.`,
      `6- تقوية الارتباط بالقرآن الكريم والسنة النبوية قولاً وعملاً.`,
      `7- تعزيز الرقابة الذاتية وتحمل المسؤولية في التعاملات اليومية.`,
      `8- تفعيل الشراكة بين المدرسة والأسرة في غرس القيم الحميدة.`,
    ];
  } else if (/رياض|قدم|سلة|طائرة|تنس|بطولة|دوري|لياقة|ماراثون|مشي|جري|سباق/.test(t)) {
    field = 'الرياضي';
    steps = [
      `1- الإعلان عن برنامج «${cleanTitle}» وتجهيز الملعب والأدوات الرياضية بإشراف ${cleanExec}.`,
      `2- تقسيم الفرق المشاركة وتوضيح القوانين واللوائح التنظيمية للطلاب.`,
      `3- إجراء التمارين التحضيرية وانطلاق منافسات «${cleanTitle}» بروح رياضية.`,
      `4- حصر النتائج النهائية وتشجيع الفائزين وتوثيق الفعالية بالشواهد.`,
      `5- تنفيذ تمارين الإحماء والسلامة البدنية قبل بدء كل جولة منافسة.`,
      `6- متابعة التحكيم العادل ورصد مستويات الأداء والمهارات الفردية للطلاب.`,
      `7- توجيه رسائل تربوية حول تقبل الفوز والخسارة والانضباط داخل الملعب.`,
      `8- إقامة مراسم التكريم الختامية وتوزيع شهادات التقدير وحفظ الشواهد.`,
    ];
    objectives = [
      `1- تعزيز اللياقة البدنية والاهتمام بالصحة العامة لدى الطلاب عبر «${cleanTitle}».`,
      `2- غرس قيم التنافس الشريف والروح الرياضية واحترام الأنظمة.`,
      `3- اكتشاف المواهب الرياضية الطلابية وصقل قدراتها داخل المدرسة.`,
      `4- تنمية روح الفريق والتعاون الإيجابي بين طلاب الفصول.`,
      `5- استثمار أوقات الفراغ في أنشطة حركية نافعة وممتعة.`,
      `6- رفع مستوى الثقة بالنفس والانضباط الذاتي لدى المشاركين.`,
      `7- تشجيع الطلاب على ممارسة النشاط البدني بانتظام خارج أوقات المدرسة.`,
      `8- ترسيخ مفهوم الاحترام المتبادل وتكافؤ الفرص بين جميع الفرق.`,
    ];
  } else if (/صحة|سمنة|تغذية|أسنان|نظافة|إسعاف|دم|سلامة|مرور|وقاية|مكافحة|تدخين|أمن/.test(t)) {
    field = 'التوعوي والصحي';
    steps = [
      `1- إعداد المادة التوعوية والوسائل الإيضاحية لبرنامج «${cleanTitle}» بقيادة ${cleanExec}.`,
      `2- تنفيذ اللقاء التوعوي وتوضيح أبرز المخاطر والسلوكيات الوقائية المرتبطة بـ«${cleanTitle}».`,
      `3- فتح باب النقاش والإجابة عن استفسارات الطلاب وعرض نماذج إرشادية.`,
      `4- توزيع التوصيات التوعوية وتوثيق أثر البرنامج بالشواهد المصورة.`,
      `5- تجهيز ركن إرشادي تفاعلي يتضمن لوحات وملصقات صحية مبسطة للطلاب.`,
      `6- عرض أمثلة عملية على العادات اليومية السليمة وكيفية تجنب السلوكيات الضارة.`,
      `7- إجراء تقييم سريع لقياس مدى استيعاب الطلاب للرسائل الوقائية.`,
      `8- إشراك الطلاب في نشر التوعية لزملائهم وإعداد التقرير الختامي.`,
    ];
    objectives = [
      `1- رفع مستوى الوعي الصحي والوقائي لدى الطلاب حول موضوع «${cleanTitle}».`,
      `2- إكساب الطلاب عادات وسلوكيات سليمة تحافظ على سلامتهم اليومية.`,
      `3- تعزيز المسؤولية الفردية تجاه الصحة والسلامة المدرسية.`,
      `4- تمكين الطلاب من نقل الرسائل الإيجابية لزملائهم وأسرهم.`,
      `5- الحد من السلوكيات الخاطئة التي قد تؤثر سلباً على صحة الطالب.`,
      `6- بناء ثقافة الوقاية المبكرة والتصرف السليم في المواقف الطارئة.`,
      `7- تشجيع الطلاب على المبادرة والمشاركة في الحملات التوعوية المدرسية.`,
      `8- دعم جودة الحياة داخل المجتمع المدرسي وتهيئة بيئة صحية آمنة.`,
    ];
  } else if (/برمجة|تقنية|روبوت|حاسب|ذكاء|رقمي|أمن سيبراني|تصميم|تطبيق/.test(t)) {
    field = 'التقني والرقمي';
    steps = [
      `1- تجهيز معمل الحاسب والأدوات الرقمية اللازمة لتنفيذ «${cleanTitle}» بإشراف ${cleanExec}.`,
      `2- تقديم شرح تطبيقي لأساسيات ومهارات «${cleanTitle}» بخطوات مبسطة.`,
      `3- تطبيق الطلاب للتدريبات العملية وبناء نماذج أولية وتبادل الخبرات.`,
      `4- استعراض منجزات الطلاب وتقديم التغذية الراجعة وتوثيق الشواهد.`,
      `5- توزيع أوراق عمل وتحديات تقنية متدرجة تناسب مستويات الطلاب.`,
      `6- تقديم الدعم الفني الفردي للطلاب وتوجيههم لتجاوز الأخطاء البرمجية.`,
      `7- تحكيم المشاريع الصغيرة وإبراز الأفكار الإبداعية والحلول المبتكرة.`,
      `8- توثيق المخرجات الرقمية ومشاركة أبرز الأعمال مع إدارة المدرسة.`,
    ];
    objectives = [
      `1- تنمية المهارات الرقمية والتقنية الحديثة لدى الطلاب في مجال «${cleanTitle}».`,
      `2- تعزيز التفكير الإبداعي وحل المشكلات بأسلوب تقني منظم.`,
      `3- تهيئة الطلاب للتعامل الواعي والآمن مع التقنية المعاصرة.`,
      `4- تشجيع الابتكار وبناء المشاريع الطلابية التطبيقية.`,
      `5- رفع كفاءة الطلاب في توظيف الأدوات الرقمية في التعلم الذاتي.`,
      `6- غرس ثقافة العمل التعاوني وتبادل المعرفة بين الفرق التقنية.`,
      `7- اكتشاف الطلاب الموهوبين تقنياً وتأهيلهم للمشاركات والمسابقات.`,
      `8- ترسيخ مبادئ الاستخدام الأخلاقي والمسؤول للتقنية والمعلومات.`,
    ];
  } else {
    steps = [
      `1- التخطيط المسبق لبرنامج «${cleanTitle}» وتحديد الأدوار ومحاور العرض بإشراف ${cleanExec}.`,
      `2- تهيئة مقر التنفيذ وتجهيز الوسائل واللوحات الداعمة لموضوع «${cleanTitle}».`,
      `3- تقديم فقرات البرنامج وتفعيل مشاركة الطلاب من خلال الحوار والتطبيق العملي.`,
      `4- تلخيص أبرز المخرجات وتكريم المشاركين وتوثيق الفعالية بالصور.`,
      `5- الإعلان عن البرنامج مسبقاً وحصر الطلاب واللجان المشاركة في التنظيم.`,
      `6- تنفيذ مسابقات أو أنشطة تفاعلية مرتبطة بمحاور «${cleanTitle}» لتعزيز الحماس.`,
      `7- قياس انطباعات الطلاب واستقبال مقترحاتهم لتطوير البرامج القادمة.`,
      `8- إعداد التقرير الختامي واعتماد الشواهد المصورة في سجل النشاط الطلابي.`,
    ];
    objectives = [
      `1- تعزيز معرفة الطلاب ووعيهم بمحاور برنامج «${cleanTitle}».`,
      `2- تنمية مهارات الإلقاء والتفاعل الإيجابي والمشاركة الطلابية الفاعلة.`,
      `3- إثراء البيئة المدرسية ببرامج ثقافية وتربوية جاذبة ومنظمة.`,
      `4- دعم بناء شخصية الطالب المتوازنة وتعزيز الانتماء للمدرسة والمجتمع.`,
      `5- اكتشاف المواهب الطلابية المتميزة وتشجيعها على الإبداع والمبادرة.`,
      `6- ترسيخ روح التعاون والعمل الجماعي بين الطلاب والمعلمين.`,
      `7- تعزيز الثقة بالنفس وتطوير مهارات التواصل والتفكير الناقد.`,
      `8- تفعيل دور الأسرة والمجتمع المدرسي في دعم الأنشطة الهادفة.`,
    ];
  }

  const limits = getReportTypeLimits(reportType);
  return {
    field,
    beneficiaries: 'الطلاب',
    beneficiariesCount: 'جميع الطلاب',
    steps: steps.slice(0, limits.maxSteps),
    objectives: objectives.slice(0, limits.maxObjectives),
  };
}

async function generateProgramReportWithAI(title, executors, executionDate, reportType = 'standard') {
  const cleanTitle = String(title || '').trim();
  const cleanExec = String(executors || '').trim() || 'إدارة النشاط الطلابي';
  const limits = getReportTypeLimits(reportType);
  const fallback = buildFallbackReportContent(cleanTitle, cleanExec, reportType);

  if (reportType === 'evidence_appendix') {
    return { ...fallback, source: 'template' };
  }
  const targetCount = limits.maxSteps;

  if (!(process.env.GROQ_API_KEY || '').trim()) {
    return { ...fallback, source: 'template' };
  }
  try {
    const sampleArray = Array.from({ length: targetCount }, (_, i) => `"${i + 1}- ..."`).join(', ');
    const prompt = `بصفتك خبير نشاط طلابي في وزارة التعليم السعودية، أنشئ بيانات تقرير لبرنامج مدرسي بعنوان: "${cleanTitle}"
نوع التقرير: "${reportType === 'developed' ? 'تقرير مطور' : 'تقرير عادي'}"
المنفذون: "${cleanExec}"
تاريخ التنفيذ: "${String(executionDate || '').trim() || 'اليوم'}"

المطلوب استنتاج التالي بدقة عالية من اسم البرنامج "${cleanTitle}" فقط:
1) مجال البرنامج ("field"): اختر المجال التربوي الأدق لهذا العنوان من كلمة أو كلمتين مثل: (المختبر، العلمي، الثقافي، الرياضي، التوعوي والصحي، القيمي والإسلامي، التقني والرقمي، الكشفي، الاجتماعي، الفني، المواطنة).
2) خطوات التنفيذ ("steps"): اكتب بالضبط ${targetCount} خطوات واقعية ومحددة جداً لطريقة تنفيذ "${cleanTitle}" نفسه (لا أكثر ولا أقل) ولا تكتب خطوات عامة مكررة.
3) الأهداف ("objectives"): اكتب بالضبط ${targetCount} أهداف تربوية دقيقة مرتبطة مباشرة بـ "${cleanTitle}" (لا أكثر ولا أقل).

أعد JSON فقط دون أي نص قبله أو بعده:
{
  "field": "مجال البرنامج المناسب للعنوان",
  "beneficiaries": "الطلاب",
  "beneficiariesCount": "جميع الطلاب",
  "steps": [${sampleArray}],
  "objectives": [${sampleArray}]
}`;
    const parsed = await runGroqJsonPrompt(
      'أنت منسق نشاط طلابي في وزارة التعليم السعودية وتعد تقارير البرامج والشواهد الرسمية بصيغة JSON فقط.',
      prompt
    );
    const parsedSteps = Array.isArray(parsed.steps) ? parsed.steps.map((s) => String(s).trim()).filter(Boolean) : [];
    const parsedObjs = Array.isArray(parsed.objectives) ? parsed.objectives.map((o) => String(o).trim()).filter(Boolean) : [];
    const mergedSteps = parsedSteps.length >= targetCount
      ? parsedSteps.slice(0, targetCount)
      : [...parsedSteps, ...fallback.steps.slice(parsedSteps.length)].slice(0, targetCount);
    const mergedObjs = parsedObjs.length >= targetCount
      ? parsedObjs.slice(0, targetCount)
      : [...parsedObjs, ...fallback.objectives.slice(parsedObjs.length)].slice(0, targetCount);
    return {
      field: String(parsed.field || '').trim() || fallback.field,
      beneficiaries: String(parsed.beneficiaries || '').trim() || fallback.beneficiaries,
      beneficiariesCount: 'جميع الطلاب',
      steps: mergedSteps,
      objectives: mergedObjs,
      source: 'groq',
    };
  } catch {
    return { ...fallback, source: 'template' };
  }
}


async function runGroqJsonPrompt(systemPrompt, userPrompt, opts) {
  const apiKey = (process.env.GROQ_API_KEY || '').trim();
  if (!apiKey) throw new Error('NO_GROQ_KEY');

  const preferredModels = [
    process.env.GROQ_MODEL?.trim(),
    'llama-3.3-70b-versatile',
    'openai/gpt-oss-120b',
    'meta-llama/llama-4-scout-17b-16e-instruct',
    'llama-3.1-8b-instant',
    'openai/gpt-oss-20b',
    'allam-2-7b',
  ].filter(Boolean);

  let availableIds = [];
  try {
    const modelsRes = await fetch('https://api.groq.com/openai/v1/models', {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    if (modelsRes.ok) {
      const modelsJson = await modelsRes.json();
      availableIds = (modelsJson.data || [])
        .map((m) => m.id)
        .filter((id) => !/whisper|guard|safeguard|orpheus|tts|embed|vision-preview/i.test(id));
    }
  } catch {}

  const candidates = availableIds.length > 0
    ? [...preferredModels.filter((m) => availableIds.includes(m)), ...availableIds.filter((id) => !preferredModels.includes(id))]
    : preferredModels;

  if (candidates.length === 0) throw new Error('لا توجد نماذج نصية متاحة في حساب Groq الحالي');

  let rawContent = '';
  let lastError = 'تعذر الاتصال بخدمة Groq';

  for (const modelId of candidates) {
    for (const useJsonMode of [true, false]) {
      const groqRes = await fetch('https://api.groq.com/openai/v1/chat/completions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          model: modelId,
          temperature: opts && typeof opts.temperature === 'number' ? opts.temperature : 0.6,
          ...(useJsonMode ? { response_format: { type: 'json_object' } } : {}),
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
        }),
      });
      const data = await groqRes.json().catch(() => ({}));
      if (groqRes.ok && data?.choices?.[0]?.message?.content) {
        rawContent = data.choices[0].message.content;
        break;
      }
      lastError = data?.error?.message || lastError;
      const msg = lastError.toLowerCase();
      if (msg.includes('does not exist') || msg.includes('do not have access') || groqRes.status === 404) break;
    }
    if (rawContent) break;
  }

  if (!rawContent) throw new Error(lastError);
  const jsonMatch = rawContent.match(/\{[\s\S]*\}/);
  return JSON.parse(jsonMatch ? jsonMatch[0] : rawContent);
}

function normalizeLoginCode(raw) {
  return String(raw ?? '')
    .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
    .replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)))
    .replace(/\s+/g, '')
    .trim();
}

function buildPgPoolConfig(rawUrl) {
  const cleaned = String(rawUrl || '')
    .trim()
    .replace(/^psql\s+/i, '')
    .replace(/^['"]|['"]$/g, '')
    .trim();
  try {
    const parsed = new URL(cleaned);
    const sslmode = (parsed.searchParams.get('sslmode') || '').toLowerCase();
    const isLocalHost = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
    parsed.searchParams.delete('sslmode');
    parsed.searchParams.delete('uselibpqcompat');
    parsed.searchParams.delete('channel_binding');
    const ssl =
      sslmode === 'disable' || isLocalHost
        ? false
        : sslmode === 'verify-full'
          ? { rejectUnauthorized: true }
          : { rejectUnauthorized: false };
    return {
      connectionString: parsed.toString(),
      ssl,
      max: 10,
      connectionTimeoutMillis: 15000,
    };
  } catch {
    const disableSsl = cleaned.includes('sslmode=disable');
    return {
      connectionString: cleaned,
      ssl: disableSsl ? false : { rejectUnauthorized: false },
      max: 10,
      connectionTimeoutMillis: 15000,
    };
  }
}

let pool = null;
function getPool() {
  if (!pool && DATABASE_URL) {
    pool = new Pool(buildPgPoolConfig(DATABASE_URL));
    pool.on('error', (err) => {
      console.error('Unexpected PostgreSQL pool error:', err);
    });
  }
  return pool;
}

function buildSystemBranchSeedUser() {
  const now = new Date().toISOString();
  return {
    id: 1,
    memberCode: 'CMD-001',
    loginCode: '245662',
    username: 'president',
    fullName: 'عبدالرحمن نسيم',
    passwordHash: bcrypt.hashSync('Admin@123', 10),
    role: 'president',
    unit: 'command',
    title: 'الرئيس المؤسس',
    phone: '0551001001',
    gradeOrDept: 'القيادة العليا',
    points: 0,
    isActive: true,
    permissions: [...ALL_PERMISSIONS],
    badges: [],
    createdAt: now,
  };
}

function createInitialData() {
  const now = new Date().toISOString();
  const adminHash = bcrypt.hashSync('Admin@123', 10);
  const sysSeed = buildSystemBranchSeedUser();
  return {
    counters: {
      users: 2,
      systemUsers: 1,
      clinicUsers: 1,
      activities: 2,
      tasks: 0,
      broadcasts: 1,
      discipline: 0,
      directives: 1,
      systemDirectives: 0,
      clinicDirectives: 0,
      submissions: 0,
      complaints: 0,
      clinicSubmissions: 0,
      clinicComplaints: 0,
      suggestions: 0,
      initiatives: 0,
      programReports: 0,
      certificates: 0,
      chatMessages: 0,
      systemChatMessages: 0,
      clinicChatMessages: 0,
      studentGroups: 0,
      groupMissions: 0,
      groupChatMessages: 0,
      systemStudentGroups: 0,
      systemGroupMissions: 0,
      systemGroupChatMessages: 0,
      clinicStudentGroups: 0,
      clinicGroupMissions: 0,
      clinicGroupChatMessages: 0,
      broadcastParticipations: 0,
      auditLogs: 0,
      systemAuditLogs: 0,
      clinicAuditLogs: 0,
      studentWarnings: 0,
      broadcastTeams: 0,
    },
    systemUsers: [{ ...sysSeed, id: 1, createdAt: now }],
    clinicUsers: [{ ...sysSeed, id: 1, createdAt: now }],
    users: [
      {
        id: 1,
        memberCode: 'CMD-001',
        loginCode: '245662',
        username: 'president',
        fullName: 'عبدالرحمن نسيم',
        passwordHash: adminHash,
        role: 'president',
        unit: 'command',
        title: 'رئيس النشاط الطلابي',
        phone: '0551001001',
        gradeOrDept: 'الإدارة العليا',
        points: 100,
        isActive: true,
        permissions: [...ALL_PERMISSIONS],
        badges: [],
        createdAt: now,
      },
      {
        id: 2,
        memberCode: 'CMD-002',
        loginCode: '324662',
        username: 'vice',
        fullName: 'خالد رحيم',
        passwordHash: adminHash,
        role: 'vice_president',
        unit: 'command',
        title: 'نائب رئيس النشاط الطلابي',
        phone: '0551001002',
        gradeOrDept: 'الإدارة العليا',
        points: 96,
        isActive: true,
        permissions: [...ALL_PERMISSIONS],
        badges: [],
        createdAt: now,
      },
    ],
    activities: [
      {
        id: 1,
        title: 'مسابقة الإلقاء والخطابة',
        unit: 'activity_1',
        category: 'ثقافي',
        description: 'مسابقة للطلاب في الإلقاء والخطابة على مسرح المدرسة.',
        eventDate: '2026-11-22',
        eventTime: '09:30',
        location: 'المسرح المدرسي',
        targetAudience: 'جميع الطلاب',
        status: 'approved',
        officerReady: true,
        officerNote: '',
        createdById: 1,
        createdByName: 'عبدالرحمن نسيم',
        approvedByName: 'عبدالرحمن نسيم',
        participantsCount: 0,
        createdAt: now,
      },
      {
        id: 2,
        title: 'دوري كرة القدم المصغر',
        unit: 'activity_2',
        category: 'رياضي',
        description: 'مباريات ودية بين فصول المرحلة المتوسطة في الفسحة.',
        eventDate: '2026-11-24',
        eventTime: '09:45',
        location: 'الملعب الرئيسي',
        targetAudience: 'جميع الطلاب',
        status: 'approved',
        officerReady: true,
        officerNote: '',
        createdById: 2,
        createdByName: 'خالد رحيم',
        approvedByName: 'عبدالرحمن نسيم',
        participantsCount: 0,
        createdAt: now,
      },
    ],
    tasks: [],
    broadcasts: [
      {
        id: 1,
        title: 'إذاعة الانضباط والهمة العالية',
        department: 'النشاط الطلابي',
        airDate: getTomorrowHijriDate(),
        airTime: '07:15',
        theme: 'القيم والانضباط',
        presenters: 'يُحدد من أفراد الإذاعة',
        supervisorName: 'إدارة النشاط الطلابي',
        status: 'approved',
        officerChecked: true,
        reviewNote: 'معتمدة مباشرة',
        segments: {
          intro: 'بسم الله الرحمن الرحيم، والصلاة والسلام على أشرف الأنبياء والمرسلين سيدنا محمد وعلى آله وصحبه أجمعين.\nمديرنا الفاضل، معلمينا الكرام، زملائي الطلاب، السلام عليكم ورحمة الله وبركاته.\nأهلاً بكم في إذاعتنا الصباحية عن الانضباط والهمة العالية.',
          quran: 'خير ما نبدأ به إذاعتنا آيات عطرة من القرآن الكريم، يتلوها على مسامعكم الطالب............\n\n﴿وَالْعَصْرِ * إِنَّ الْإِنسَانَ لَفِي خُسْرٍ * إِلَّا الَّذِينَ آمَنُوا وَعَمِلُوا الصَّالِحَاتِ وَتَوَاصَوْا بِالْحَقِّ وَتَوَاصَوْا بِالصَّبْرِ﴾.',
          hadith: 'والآن مع الحديث الشريف، يقدمه الطالب............\n\nقال رسول الله ﷺ: «كُلُّكُمْ رَاعٍ وَكُلُّكُمْ مَسْؤُولٌ عَنْ رَعِيَّتِهِ».',
          morningWord: 'والآن مع كلمة الصباح، يقدمها الطالب............\n\nالالتزام بالوقت والمحافظة على النظام سر تميز الطالب المتفوق، وبناء مستقبل مشرق بالعلم والعمل.',
          didYouKnow: 'والآن مع فقرة هل تعلم، يقدمها الطالب............\n\n• هل تعلم أن الاستيقاظ المبكر ينشط الذاكرة ويزيد التركيز في الحصص؟\n• هل تعلم أن تنظيم الوقت يرفع التحصيل الدراسي؟\n• هل تعلم أن الانضباط المدرسي يعكس وعي الطالب واحترامه لنفسه؟',
          closing: 'وفي ختام إذاعتنا المدرسية، نشكركم على حسن استماعكم، ونتمنى لكم يوماً دراسياً سعيداً.\nوالسلام عليكم ورحمة الله وبركاته.',
        },
        createdAt: now,
      },
    ],
    broadcastParticipations: [],
    disciplineLogs: [],
    directives: [
      {
        id: 1,
        title: 'بدء استقبال إنجازات واقتراحات الطلاب',
        content: 'نرحب بجميع الطلاب المسجلين في النشاط لرفع إنجازاتهم واقتراحاتهم عبر المنصة ليتم تقييمها واحتساب نقاطها.',
        targetUnit: 'all',
        priority: 'normal',
        issuedById: 1,
        issuedByName: 'عبدالرحمن نسيم',
        issuedByRole: 'president',
        acknowledgedByIds: [1],
        createdAt: now,
      },
    ],
    systemDirectives: [],
    clinicDirectives: [],
    submissions: [],
    complaints: [],
    clinicSubmissions: [],
    clinicComplaints: [],
    suggestions: [],
    initiatives: [],
    programReports: [],
    certificates: [],
    chatMessages: [],
    systemChatMessages: [],
    clinicChatMessages: [],
    chatMessageReads: [],
    chatSettings: {
      mutedAll: false,
      mutedByName: null,
      mutedUserIds: [],
      allowedUserIds: [],
      imageMode: 'all',
      allowedImageUserIds: [],
      deniedImageUserIds: [],
      updatedAt: now,
    },
    systemChatSettings: {
      mutedAll: false,
      mutedByName: null,
      mutedUserIds: [],
      allowedUserIds: [],
      imageMode: 'all',
      allowedImageUserIds: [],
      deniedImageUserIds: [],
      updatedAt: now,
    },
    clinicChatSettings: {
      mutedAll: false,
      mutedByName: null,
      mutedUserIds: [],
      allowedUserIds: [],
      imageMode: 'all',
      allowedImageUserIds: [],
      deniedImageUserIds: [],
      updatedAt: now,
    },
    pushSubscriptions: [],
    pushVapidKeys: null,
    studentGroups: [],
    groupMissions: [],
    groupChatMessages: [],
    systemStudentGroups: [],
    systemGroupMissions: [],
    systemGroupChatMessages: [],
    clinicStudentGroups: [],
    clinicGroupMissions: [],
    clinicGroupChatMessages: [],
    auditLogs: [],
    systemAuditLogs: [],
    clinicAuditLogs: [],
    studentWarnings: [],
    broadcastTeams: [],
    systemSettings: { ...DEFAULT_SYSTEM_SETTINGS, updatedAt: now },
    systemBranchSettings: { ...DEFAULT_SYSTEM_SETTINGS, updatedAt: now },
    clinicBranchSettings: { ...DEFAULT_SYSTEM_SETTINGS, updatedAt: now },
    systemDutySchedule: {},
    permissionsV2Upgraded: true,
    permissionsV3Upgraded: true,
    broadcastCatalogV1Upgraded: true,
  };
}

function readLocal() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = createInitialData();
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }
  const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  parsed.counters = {
    users: 0,
    systemUsers: 0,
    clinicUsers: 0,
    activities: 0,
    tasks: 0,
    broadcasts: 0,
    discipline: 0,
    directives: 0,
    systemDirectives: 0,
    clinicDirectives: 0,
    submissions: 0,
    complaints: 0,
    clinicSubmissions: 0,
    clinicComplaints: 0,
    suggestions: 0,
    initiatives: 0,
    programReports: 0,
    certificates: 0,
    chatMessages: 0,
    systemChatMessages: 0,
    clinicChatMessages: 0,
    studentGroups: 0,
    groupMissions: 0,
    groupChatMessages: 0,
    systemStudentGroups: 0,
    systemGroupMissions: 0,
    systemGroupChatMessages: 0,
    clinicStudentGroups: 0,
    clinicGroupMissions: 0,
    clinicGroupChatMessages: 0,
    broadcastParticipations: 0,
    auditLogs: 0,
    systemAuditLogs: 0,
    clinicAuditLogs: 0,
    studentWarnings: 0,
    broadcastTeams: 0,
    ...(parsed.counters || {}),
  };
  parsed.users = (parsed.users || []).map((u) => ({
    title: '',
    ...u,
    badges: parseBadgesJson(u.badges),
  }));
  parsed.activities = (parsed.activities || []).map((a) => ({
    targetAudience: '',
    officerNote: '',
    createdById: 1,
    approvedByName: null,
    participantsCount: 0,
    ...a,
  }));
  parsed.tasks = parsed.tasks || [];
  parsed.broadcasts = (parsed.broadcasts || []).map((b) => ({
    department: 'النشاط الطلابي',
    reviewNote: '',
    ...b,
    department: b.department || 'النشاط الطلابي',
  }));
  parsed.broadcastParticipations = Array.isArray(parsed.broadcastParticipations) ? parsed.broadcastParticipations : [];
  parsed.disciplineLogs = (parsed.disciplineLogs || []).map((d) => ({
    recordedById: 1,
    ...d,
  }));
  parsed.directives = (parsed.directives || []).map((d) => ({
    issuedById: 1,
    ...d,
    acknowledgedByIds: Array.isArray(d.acknowledgedByIds) ? d.acknowledgedByIds : [],
  }));
  parsed.systemDirectives = (Array.isArray(parsed.systemDirectives) ? parsed.systemDirectives : []).map((d) => ({
    issuedById: 1,
    ...d,
    acknowledgedByIds: Array.isArray(d.acknowledgedByIds) ? d.acknowledgedByIds : [],
  }));
  parsed.clinicDirectives = (Array.isArray(parsed.clinicDirectives) ? parsed.clinicDirectives : []).map((d) => ({
    issuedById: 1,
    ...d,
    acknowledgedByIds: Array.isArray(d.acknowledgedByIds) ? d.acknowledgedByIds : [],
  }));
  parsed.submissions = parsed.submissions || [];
  parsed.complaints = parsed.complaints || [];
  parsed.clinicSubmissions = Array.isArray(parsed.clinicSubmissions) ? parsed.clinicSubmissions : [];
  parsed.clinicComplaints = Array.isArray(parsed.clinicComplaints) ? parsed.clinicComplaints : [];
  parsed.suggestions = parsed.suggestions || [];
  parsed.initiatives = Array.isArray(parsed.initiatives) ? parsed.initiatives : [];
  parsed.programReports = (parsed.programReports || []).map((r) => {
    const rawCount = String(r.beneficiariesCount || '').trim();
    const normalizedCount = (!rawCount || rawCount === 'اقل من 70 طالب' || rawCount === 'أقل من 70 طالب')
      ? 'جميع الطلاب'
      : rawCount;
    return {
      ...r,
      reportType: normalizeReportType(r.reportType),
      departmentName: r.departmentName || 'النشاط الطلابي',
      beneficiariesCount: normalizedCount,
      participants: r.participants || '',
      location: r.location || '',
      duration: r.duration || '',
      teacherTitle: r.teacherTitle || '',
      teacherName: r.teacherName || '',
      supervisorTitle: r.supervisorTitle || '',
      supervisorName: r.supervisorName || '',
    };
  });
  parsed.certificates = parsed.certificates || [];
  parsed.chatMessages = Array.isArray(parsed.chatMessages) ? parsed.chatMessages : [];
  parsed.systemChatMessages = Array.isArray(parsed.systemChatMessages) ? parsed.systemChatMessages : [];
  parsed.clinicChatMessages = Array.isArray(parsed.clinicChatMessages) ? parsed.clinicChatMessages : [];
  parsed.chatMessageReads = Array.isArray(parsed.chatMessageReads) ? parsed.chatMessageReads : [];
  parsed.chatSettings = normalizeChatSettings(parsed.chatSettings);
  parsed.systemChatSettings = normalizeChatSettings(parsed.systemChatSettings);
  parsed.clinicChatSettings = normalizeChatSettings(parsed.clinicChatSettings);
  parsed.pushSubscriptions = Array.isArray(parsed.pushSubscriptions) ? parsed.pushSubscriptions : [];
  parsed.pushVapidKeys = parsed.pushVapidKeys || null;
  parsed.studentGroups = Array.isArray(parsed.studentGroups) ? parsed.studentGroups : [];
  parsed.groupMissions = Array.isArray(parsed.groupMissions) ? parsed.groupMissions : [];
  parsed.groupChatMessages = Array.isArray(parsed.groupChatMessages) ? parsed.groupChatMessages : [];
  parsed.systemStudentGroups = Array.isArray(parsed.systemStudentGroups) ? parsed.systemStudentGroups : [];
  parsed.systemGroupMissions = Array.isArray(parsed.systemGroupMissions) ? parsed.systemGroupMissions : [];
  parsed.systemGroupChatMessages = Array.isArray(parsed.systemGroupChatMessages) ? parsed.systemGroupChatMessages : [];
  parsed.clinicStudentGroups = Array.isArray(parsed.clinicStudentGroups) ? parsed.clinicStudentGroups : [];
  parsed.clinicGroupMissions = Array.isArray(parsed.clinicGroupMissions) ? parsed.clinicGroupMissions : [];
  parsed.clinicGroupChatMessages = Array.isArray(parsed.clinicGroupChatMessages) ? parsed.clinicGroupChatMessages : [];
  parsed.auditLogs = Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [];
  parsed.systemAuditLogs = Array.isArray(parsed.systemAuditLogs) ? parsed.systemAuditLogs : [];
  parsed.clinicAuditLogs = Array.isArray(parsed.clinicAuditLogs) ? parsed.clinicAuditLogs : [];
  parsed.studentWarnings = Array.isArray(parsed.studentWarnings) ? parsed.studentWarnings : [];
  parsed.broadcastTeams = Array.isArray(parsed.broadcastTeams) ? parsed.broadcastTeams : [];
  parsed.systemSettings = normalizeSystemSettings(parsed.systemSettings);
  parsed.systemBranchSettings = normalizeSystemSettings(parsed.systemBranchSettings || DEFAULT_SYSTEM_SETTINGS);
  parsed.clinicBranchSettings = normalizeSystemSettings(parsed.clinicBranchSettings || DEFAULT_SYSTEM_SETTINGS);
  parsed.systemDutySchedule = parsed.systemDutySchedule && typeof parsed.systemDutySchedule === 'object' ? parsed.systemDutySchedule : {};

  let dirty = false;
  if (!parsed.permissionsV2Upgraded) {
    const legacySix = [
      'manage_directory',
      'manage_broadcasts',
      'manage_activities',
      'manage_discipline',
      'review_submissions',
      'issue_directives',
    ];
    for (const u of parsed.users) {
      if (u.role === 'president' || u.role === 'vice_president') {
        const currentPerms = Array.isArray(u.permissions) ? u.permissions : legacySix;
        if (legacySix.every((p) => currentPerms.includes(p))) {
          u.permissions = Array.from(new Set([...currentPerms, ...ALL_PERMISSIONS]));
        }
      }
    }
    parsed.permissionsV2Upgraded = true;
    dirty = true;
  }
  if (!parsed.permissionsV3Upgraded) {
    const v2Twelve = [
      'manage_directory',
      'manage_broadcasts',
      'manage_activities',
      'manage_reports',
      'manage_groups',
      'manage_discipline',
      'award_badges',
      'manage_certificates',
      'manage_wheel',
      'review_submissions',
      'issue_directives',
      'moderate_chat',
    ];
    for (const u of parsed.users) {
      if (u.unit === 'exempt') continue;
      const base = Array.isArray(u.permissions) ? [...u.permissions] : [...(DEFAULT_ROLE_PERMISSIONS[u.role] || [])];
      const next = new Set(base);
      if (u.username === 'president' || ((u.role === 'president' || u.role === 'vice_president') && v2Twelve.every((p) => next.has(p)))) {
        for (const p of ALL_PERMISSIONS) next.add(p);
      } else {
        if (next.has('manage_broadcasts')) {
          next.add('manage_broadcast_teams');
          next.add('manage_broadcast_attendance');
        }
        if (next.has('manage_discipline') || next.has('issue_directives')) {
          next.add('manage_warnings');
        }
        if (next.has('manage_reports')) {
          next.add('view_monitoring');
        }
        if (u.role === 'teacher' || u.role === 'president') {
          next.add('view_audit_logs');
        }
        if (next.has('award_badges')) {
          next.add('view_leaderboard');
        }
        if (isMgmt(u.role, parsed.systemSettings)) {
          next.add('view_leaderboard');
          next.add('manage_settings');
        }
      }
      u.permissions = Array.from(next);
    }
    parsed.permissionsV3Upgraded = true;
    dirty = true;
  }
  if (!parsed.broadcastCatalogV1Upgraded) {
    const sys = parsed.systemSettings;
    let changed = false;
    const units = Array.isArray(sys.unitDefinitions) ? [...sys.unitDefinitions] : [];
    const bIdx = units.findIndex((u) => u.key === 'broadcast');
    if (bIdx === -1) {
      units.splice(Math.min(2, units.length), 0, { key: 'broadcast', label: 'لجنة الإذاعة المدرسية' });
      changed = true;
    } else if (units[bIdx].label === 'الإذاعة' || units[bIdx].label === 'الإذاعة المدرسية') {
      units[bIdx] = { ...units[bIdx], label: 'لجنة الإذاعة المدرسية' };
      changed = true;
    }
    const roles = Array.isArray(sys.roleDefinitions) ? [...sys.roleDefinitions] : [];
    if (!roles.some((r) => r.key === 'broadcast_member')) {
      const insertAt = Math.max(0, roles.findIndex((r) => r.key === 'student'));
      roles.splice(insertAt + 1, 0, {
        key: 'broadcast_member',
        label: 'فرد (إذاعة مدرسية)',
        isManagement: false,
      });
      changed = true;
    }
    if (changed) {
      parsed.systemSettings = normalizeSystemSettings({
        ...sys,
        unitDefinitions: units,
        roleDefinitions: roles,
      });
    }
    parsed.broadcastCatalogV1Upgraded = true;
    dirty = true;
  }

  let systemUsers = Array.isArray(parsed.systemUsers)
    ? parsed.systemUsers.map((u) => ({ title: '', ...u, badges: parseBadgesJson(u.badges) }))
    : [];
  if (systemUsers.length === 0) {
    systemUsers = [{ ...buildSystemBranchSeedUser(), id: 1, createdAt: new Date().toISOString() }];
    parsed.counters.systemUsers = Math.max(1, Number(parsed.counters.systemUsers || 0));
    dirty = true;
  } else {
    let hasPres = false;
    for (const su of systemUsers) {
      if (su.username === 'president') {
        hasPres = true;
        if (!su.loginCode) { su.loginCode = '245662'; dirty = true; }
        if (!su.isActive) { su.isActive = true; dirty = true; }
        su.permissions = [...ALL_PERMISSIONS];
      }
    }
    if (!hasPres) {
      const nextSysId = systemUsers.reduce((m, u) => Math.max(m, Number(u.id || 0)), 0) + 1;
      systemUsers.unshift({ ...buildSystemBranchSeedUser(), id: nextSysId, createdAt: new Date().toISOString() });
      parsed.counters.systemUsers = Math.max(Number(parsed.counters.systemUsers || 0), nextSysId);
      dirty = true;
    }
    const maxSysId = systemUsers.reduce((m, u) => Math.max(m, Number(u.id || 0)), 0);
    if (Number(parsed.counters.systemUsers || 0) < maxSysId) {
      parsed.counters.systemUsers = maxSysId;
      dirty = true;
    }
  }
  parsed.systemUsers = systemUsers;

  let clinicUsers = Array.isArray(parsed.clinicUsers)
    ? parsed.clinicUsers.map((u) => ({ title: '', ...u, badges: parseBadgesJson(u.badges) }))
    : [];
  if (clinicUsers.length === 0) {
    clinicUsers = [{ ...buildSystemBranchSeedUser(), id: 1, createdAt: new Date().toISOString() }];
    parsed.counters.clinicUsers = Math.max(1, Number(parsed.counters.clinicUsers || 0));
    dirty = true;
  } else {
    let hasPres = false;
    for (const cu of clinicUsers) {
      if (cu.username === 'president') {
        hasPres = true;
        if (!cu.loginCode) { cu.loginCode = '245662'; dirty = true; }
        if (!cu.isActive) { cu.isActive = true; dirty = true; }
        cu.permissions = [...ALL_PERMISSIONS];
      }
    }
    if (!hasPres) {
      const nextClinicId = clinicUsers.reduce((m, u) => Math.max(m, Number(u.id || 0)), 0) + 1;
      clinicUsers.unshift({ ...buildSystemBranchSeedUser(), id: nextClinicId, createdAt: new Date().toISOString() });
      parsed.counters.clinicUsers = Math.max(Number(parsed.counters.clinicUsers || 0), nextClinicId);
      dirty = true;
    }
    const maxClinicId = clinicUsers.reduce((m, u) => Math.max(m, Number(u.id || 0)), 0);
    if (Number(parsed.counters.clinicUsers || 0) < maxClinicId) {
      parsed.counters.clinicUsers = maxClinicId;
      dirty = true;
    }
  }
  parsed.clinicUsers = clinicUsers;
  if (dirty) writeLocal(parsed);
  return parsed;
}

function writeLocal(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
}

let dbInitPromise = null;
async function ensureReady() {
  if (!isNeon) {
    readLocal();
    return;
  }
  if (!dbInitPromise) {
    dbInitPromise = (async () => {
      const p = getPool();
      await p.query(`
        CREATE TABLE IF NOT EXISTS users (
          id SERIAL PRIMARY KEY,
          member_code TEXT NOT NULL UNIQUE,
          login_code TEXT NOT NULL UNIQUE,
          username TEXT NOT NULL UNIQUE,
          full_name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL,
          unit TEXT NOT NULL,
          title TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '',
          grade_or_dept TEXT NOT NULL DEFAULT '',
          points INTEGER NOT NULL DEFAULT 0,
          is_active BOOLEAN NOT NULL DEFAULT TRUE,
          permissions JSONB,
          badges_json TEXT NOT NULL DEFAULT '[]',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE users ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT '';
        ALTER TABLE users ADD COLUMN IF NOT EXISTS permissions JSONB;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS badges_json TEXT NOT NULL DEFAULT '[]';
        CREATE TABLE IF NOT EXISTS system_users (
          id SERIAL PRIMARY KEY,
          member_code TEXT NOT NULL UNIQUE,
          login_code TEXT NOT NULL DEFAULT '',
          username TEXT NOT NULL UNIQUE,
          full_name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL,
          unit TEXT NOT NULL,
          title TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '',
          grade_or_dept TEXT NOT NULL DEFAULT '',
          points INTEGER NOT NULL DEFAULT 0,
          is_active BOOLEAN NOT NULL DEFAULT TRUE,
          permissions JSONB,
          badges_json TEXT NOT NULL DEFAULT '[]',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS clinic_users (
          id SERIAL PRIMARY KEY,
          member_code TEXT NOT NULL UNIQUE,
          login_code TEXT NOT NULL DEFAULT '',
          username TEXT NOT NULL UNIQUE,
          full_name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL,
          unit TEXT NOT NULL,
          title TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '',
          grade_or_dept TEXT NOT NULL DEFAULT '',
          points INTEGER NOT NULL DEFAULT 0,
          is_active BOOLEAN NOT NULL DEFAULT TRUE,
          permissions JSONB,
          badges_json TEXT NOT NULL DEFAULT '[]',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS activities (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          unit TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'عام',
          description TEXT NOT NULL DEFAULT '',
          event_date TEXT NOT NULL,
          event_time TEXT NOT NULL,
          location TEXT NOT NULL DEFAULT '',
          target_audience TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'approved',
          officer_ready BOOLEAN NOT NULL DEFAULT FALSE,
          officer_note TEXT NOT NULL DEFAULT '',
          created_by_id INTEGER NOT NULL DEFAULT 1,
          created_by_name TEXT NOT NULL DEFAULT '',
          approved_by_name TEXT,
          participants_count INTEGER NOT NULL DEFAULT 0,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE activities ADD COLUMN IF NOT EXISTS target_audience TEXT NOT NULL DEFAULT '';
        ALTER TABLE activities ADD COLUMN IF NOT EXISTS officer_note TEXT NOT NULL DEFAULT '';
        ALTER TABLE activities ADD COLUMN IF NOT EXISTS created_by_id INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE activities ADD COLUMN IF NOT EXISTS approved_by_name TEXT;
        ALTER TABLE activities ADD COLUMN IF NOT EXISTS participants_count INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE IF NOT EXISTS tasks (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          unit TEXT NOT NULL,
          activity_id INTEGER,
          assigned_to_id INTEGER,
          assigned_to_name TEXT NOT NULL DEFAULT '',
          created_by_name TEXT NOT NULL,
          due_date TEXT NOT NULL,
          priority TEXT NOT NULL DEFAULT 'normal',
          status TEXT NOT NULL DEFAULT 'pending',
          notes TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS broadcasts (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          department TEXT NOT NULL DEFAULT 'النشاط الطلابي',
          air_date TEXT NOT NULL,
          air_time TEXT NOT NULL,
          theme TEXT NOT NULL DEFAULT 'عام',
          presenters TEXT NOT NULL DEFAULT '',
          supervisor_name TEXT NOT NULL DEFAULT 'الإدارة',
          status TEXT NOT NULL DEFAULT 'pending_approval',
          officer_checked BOOLEAN NOT NULL DEFAULT FALSE,
          review_note TEXT NOT NULL DEFAULT '',
          segments JSONB NOT NULL DEFAULT '{}'::jsonb,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE broadcasts ADD COLUMN IF NOT EXISTS review_note TEXT NOT NULL DEFAULT '';
        ALTER TABLE broadcasts ADD COLUMN IF NOT EXISTS department TEXT NOT NULL DEFAULT 'النشاط الطلابي';
        ALTER TABLE broadcasts ADD COLUMN IF NOT EXISTS team_id INTEGER;
        ALTER TABLE broadcasts ADD COLUMN IF NOT EXISTS team_name TEXT NOT NULL DEFAULT '';
        CREATE TABLE IF NOT EXISTS broadcast_participations (
          id SERIAL PRIMARY KEY,
          broadcast_id INTEGER NOT NULL,
          broadcast_title TEXT NOT NULL,
          broadcast_air_date TEXT NOT NULL DEFAULT '',
          student_id INTEGER NOT NULL,
          student_name TEXT NOT NULL,
          student_code TEXT NOT NULL DEFAULT '',
          student_unit TEXT NOT NULL DEFAULT 'general',
          segment_key TEXT NOT NULL,
          segment_label TEXT NOT NULL,
          attendance_status TEXT NOT NULL DEFAULT 'registered',
          deducted_points INTEGER NOT NULL DEFAULT 0,
          discipline_log_id INTEGER,
          marked_by_name TEXT,
          marked_at TEXT,
          applied_date TEXT NOT NULL,
          transferred_from_id INTEGER,
          transferred_from_name TEXT,
          transferred_to_team_name TEXT,
          transferred_at TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE broadcast_participations ADD COLUMN IF NOT EXISTS transferred_from_id INTEGER;
        ALTER TABLE broadcast_participations ADD COLUMN IF NOT EXISTS transferred_from_name TEXT;
        ALTER TABLE broadcast_participations ADD COLUMN IF NOT EXISTS transferred_to_team_name TEXT;
        ALTER TABLE broadcast_participations ADD COLUMN IF NOT EXISTS transferred_at TEXT;
        CREATE TABLE IF NOT EXISTS discipline_logs (
          id SERIAL PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          user_name TEXT NOT NULL,
          user_code TEXT NOT NULL,
          unit TEXT NOT NULL,
          category TEXT NOT NULL,
          points_delta INTEGER NOT NULL DEFAULT 0,
          note TEXT NOT NULL,
          recorded_by_id INTEGER NOT NULL DEFAULT 1,
          recorded_by_name TEXT NOT NULL,
          log_date TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE discipline_logs ADD COLUMN IF NOT EXISTS recorded_by_id INTEGER NOT NULL DEFAULT 1;
        CREATE TABLE IF NOT EXISTS directives (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          content TEXT NOT NULL,
          target_unit TEXT NOT NULL DEFAULT 'all',
          priority TEXT NOT NULL DEFAULT 'normal',
          issued_by_id INTEGER NOT NULL DEFAULT 1,
          issued_by_name TEXT NOT NULL,
          issued_by_role TEXT NOT NULL,
          acknowledged_by_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE directives ADD COLUMN IF NOT EXISTS issued_by_id INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE directives ADD COLUMN IF NOT EXISTS acknowledged_by_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
        CREATE TABLE IF NOT EXISTS system_directives (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          content TEXT NOT NULL,
          target_unit TEXT NOT NULL DEFAULT 'all',
          priority TEXT NOT NULL DEFAULT 'normal',
          issued_by_id INTEGER NOT NULL DEFAULT 1,
          issued_by_name TEXT NOT NULL,
          issued_by_role TEXT NOT NULL,
          acknowledged_by_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS clinic_directives (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          content TEXT NOT NULL,
          target_unit TEXT NOT NULL DEFAULT 'all',
          priority TEXT NOT NULL DEFAULT 'normal',
          issued_by_id INTEGER NOT NULL DEFAULT 1,
          issued_by_name TEXT NOT NULL,
          issued_by_role TEXT NOT NULL,
          acknowledged_by_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS submissions (
          id SERIAL PRIMARY KEY,
          student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          student_name TEXT NOT NULL,
          student_code TEXT NOT NULL,
          unit TEXT NOT NULL,
          title TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          activity_date TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          awarded_points INTEGER NOT NULL DEFAULT 0,
          admin_note TEXT NOT NULL DEFAULT '',
          reviewed_by_name TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS complaints (
          id SERIAL PRIMARY KEY,
          reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          reporter_name TEXT NOT NULL,
          target_student_name TEXT NOT NULL,
          reason TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'new',
          admin_response TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS clinic_submissions (
          id SERIAL PRIMARY KEY,
          student_id INTEGER NOT NULL REFERENCES clinic_users(id) ON DELETE CASCADE,
          student_name TEXT NOT NULL,
          student_code TEXT NOT NULL,
          unit TEXT NOT NULL,
          title TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          activity_date TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          awarded_points INTEGER NOT NULL DEFAULT 0,
          admin_note TEXT NOT NULL DEFAULT '',
          reviewed_by_name TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS clinic_complaints (
          id SERIAL PRIMARY KEY,
          reporter_id INTEGER NOT NULL REFERENCES clinic_users(id) ON DELETE CASCADE,
          reporter_name TEXT NOT NULL,
          target_student_name TEXT NOT NULL,
          reason TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'new',
          admin_response TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS suggestions (
          id SERIAL PRIMARY KEY,
          student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          student_name TEXT NOT NULL,
          title TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'new',
          admin_response TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS initiatives (
          id SERIAL PRIMARY KEY,
          student_id INTEGER NOT NULL,
          student_name TEXT NOT NULL,
          student_code TEXT NOT NULL DEFAULT '',
          unit TEXT NOT NULL DEFAULT 'general',
          title TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'تطوعية',
          target_unit TEXT NOT NULL DEFAULT 'general',
          resources TEXT NOT NULL DEFAULT '',
          expected_impact TEXT NOT NULL DEFAULT '',
          details TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'pending',
          awarded_points INTEGER NOT NULL DEFAULT 0,
          admin_note TEXT NOT NULL DEFAULT '',
          reviewed_by_name TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS program_reports (
          id SERIAL PRIMARY KEY,
          report_type TEXT NOT NULL DEFAULT 'standard',
          school_name TEXT NOT NULL DEFAULT 'مدرسة الحديبية المتوسطة',
          department_name TEXT NOT NULL DEFAULT 'النشاط الطلابي',
          title TEXT NOT NULL,
          field TEXT NOT NULL DEFAULT 'النشاط الطلابي',
          executors TEXT NOT NULL DEFAULT '',
          participants TEXT NOT NULL DEFAULT '',
          location TEXT NOT NULL DEFAULT '',
          duration TEXT NOT NULL DEFAULT '',
          execution_date TEXT NOT NULL DEFAULT '',
          beneficiaries TEXT NOT NULL DEFAULT 'الطلاب',
          beneficiaries_count TEXT NOT NULL DEFAULT 'جميع الطلاب',
          steps JSONB NOT NULL DEFAULT '[]'::jsonb,
          objectives JSONB NOT NULL DEFAULT '[]'::jsonb,
          images JSONB NOT NULL DEFAULT '[]'::jsonb,
          teacher_title TEXT NOT NULL DEFAULT '',
          teacher_name TEXT NOT NULL DEFAULT '',
          supervisor_title TEXT NOT NULL DEFAULT '',
          supervisor_name TEXT NOT NULL DEFAULT '',
          created_by_id INTEGER NOT NULL,
          created_by_name TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS department_name TEXT NOT NULL DEFAULT 'النشاط الطلابي';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS report_type TEXT NOT NULL DEFAULT 'standard';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS participants TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS duration TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS teacher_title TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS teacher_name TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS supervisor_title TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ADD COLUMN IF NOT EXISTS supervisor_name TEXT NOT NULL DEFAULT '';
        ALTER TABLE program_reports ALTER COLUMN beneficiaries_count SET DEFAULT 'جميع الطلاب';
        UPDATE program_reports SET beneficiaries_count = 'جميع الطلاب' WHERE beneficiaries_count = '' OR beneficiaries_count IN ('اقل من 70 طالب', 'أقل من 70 طالب');
        CREATE TABLE IF NOT EXISTS certificates (
          id SERIAL PRIMARY KEY,
          student_id INTEGER,
          recipient_name TEXT NOT NULL,
          grade_or_title TEXT NOT NULL DEFAULT '',
          certificate_type TEXT NOT NULL DEFAULT 'شهادة شكر وتقدير',
          reason TEXT NOT NULL DEFAULT '',
          school_name TEXT NOT NULL DEFAULT 'مدرسة الحديبية المتوسطة',
          issuer_title TEXT NOT NULL DEFAULT 'رئيس النشاط الطلابي',
          issuer_name TEXT NOT NULL DEFAULT '',
          principal_name TEXT NOT NULL DEFAULT '',
          issue_date TEXT NOT NULL,
          template_style TEXT NOT NULL DEFAULT 'acfms_1',
          created_by_id INTEGER NOT NULL,
          created_by_name TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS chat_messages (
          id SERIAL PRIMARY KEY,
          sender_id INTEGER NOT NULL,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_unit TEXT NOT NULL,
          sender_is_supreme BOOLEAN NOT NULL DEFAULT FALSE,
          text_content TEXT NOT NULL DEFAULT '',
          image_data TEXT,
          reply_to JSONB,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '2 days')
        );
        CREATE INDEX IF NOT EXISTS idx_chat_messages_expires_at ON chat_messages (expires_at);
        CREATE TABLE IF NOT EXISTS system_chat_messages (
          id SERIAL PRIMARY KEY,
          sender_id INTEGER NOT NULL,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_unit TEXT NOT NULL,
          sender_is_supreme BOOLEAN NOT NULL DEFAULT FALSE,
          text_content TEXT NOT NULL DEFAULT '',
          image_data TEXT,
          reply_to JSONB,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '2 days')
        );
        CREATE INDEX IF NOT EXISTS idx_system_chat_messages_expires_at ON system_chat_messages (expires_at);
        CREATE TABLE IF NOT EXISTS clinic_chat_messages (
          id SERIAL PRIMARY KEY,
          sender_id INTEGER NOT NULL,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_unit TEXT NOT NULL,
          sender_is_supreme BOOLEAN NOT NULL DEFAULT FALSE,
          text_content TEXT NOT NULL DEFAULT '',
          image_data TEXT,
          reply_to JSONB,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '2 days')
        );
        CREATE INDEX IF NOT EXISTS idx_clinic_chat_messages_expires_at ON clinic_chat_messages (expires_at);
        CREATE TABLE IF NOT EXISTS chat_message_reads (
          branch TEXT NOT NULL DEFAULT 'activity',
          message_id INTEGER NOT NULL,
          user_id INTEGER NOT NULL,
          full_name TEXT NOT NULL DEFAULT '',
          role TEXT NOT NULL DEFAULT 'student',
          read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          PRIMARY KEY (branch, message_id, user_id)
        );
        CREATE INDEX IF NOT EXISTS idx_chat_message_reads_branch_msg ON chat_message_reads (branch, message_id);
        CREATE TABLE IF NOT EXISTS chat_settings (
          id INTEGER PRIMARY KEY,
          muted_all BOOLEAN NOT NULL DEFAULT FALSE,
          muted_by_name TEXT,
          moderation_json JSONB NOT NULL DEFAULT '{}'::jsonb,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        ALTER TABLE chat_settings ADD COLUMN IF NOT EXISTS moderation_json JSONB NOT NULL DEFAULT '{}'::jsonb;
        INSERT INTO chat_settings (id, muted_all, muted_by_name, moderation_json)
        VALUES (1, FALSE, NULL, '{}'::jsonb)
        ON CONFLICT (id) DO NOTHING;
        INSERT INTO chat_settings (id, muted_all, muted_by_name, moderation_json)
        VALUES (2, FALSE, NULL, '{}'::jsonb)
        ON CONFLICT (id) DO NOTHING;
        INSERT INTO chat_settings (id, muted_all, muted_by_name, moderation_json)
        VALUES (3, FALSE, NULL, '{}'::jsonb)
        ON CONFLICT (id) DO NOTHING;
        CREATE TABLE IF NOT EXISTS push_subscriptions (
          id SERIAL PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          endpoint TEXT NOT NULL UNIQUE,
          p256dh TEXT NOT NULL,
          auth TEXT NOT NULL,
          user_agent TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user_id ON push_subscriptions (user_id);
        CREATE TABLE IF NOT EXISTS push_vapid_config (
          id INTEGER PRIMARY KEY,
          public_key TEXT NOT NULL,
          private_key TEXT NOT NULL,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS student_groups (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          color TEXT NOT NULL DEFAULT 'teal',
          leader_id INTEGER,
          member_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
          notes TEXT NOT NULL DEFAULT '',
          created_by_id INTEGER NOT NULL DEFAULT 1,
          created_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS group_missions (
          id SERIAL PRIMARY KEY,
          group_id INTEGER NOT NULL REFERENCES student_groups(id) ON DELETE CASCADE,
          kind TEXT NOT NULL DEFAULT 'mission',
          title TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          due_date TEXT NOT NULL DEFAULT '',
          priority TEXT NOT NULL DEFAULT 'normal',
          status TEXT NOT NULL DEFAULT 'pending',
          created_by_id INTEGER NOT NULL DEFAULT 0,
          created_by_name TEXT NOT NULL DEFAULT '',
          updated_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_group_missions_group_id ON group_missions (group_id);
        CREATE TABLE IF NOT EXISTS group_chat_messages (
          id SERIAL PRIMARY KEY,
          group_id INTEGER NOT NULL REFERENCES student_groups(id) ON DELETE CASCADE,
          sender_id INTEGER NOT NULL,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_is_supreme BOOLEAN NOT NULL DEFAULT FALSE,
          sender_is_leader BOOLEAN NOT NULL DEFAULT FALSE,
          text_content TEXT NOT NULL DEFAULT '',
          image_data TEXT,
          reply_to JSONB,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_group_chat_group_id ON group_chat_messages (group_id);
        CREATE TABLE IF NOT EXISTS system_groups (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          color TEXT NOT NULL DEFAULT 'teal',
          leader_id INTEGER,
          member_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
          notes TEXT NOT NULL DEFAULT '',
          created_by_id INTEGER NOT NULL DEFAULT 0,
          created_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS system_group_missions (
          id SERIAL PRIMARY KEY,
          group_id INTEGER NOT NULL REFERENCES system_groups(id) ON DELETE CASCADE,
          kind TEXT NOT NULL DEFAULT 'mission',
          title TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          due_date TEXT NOT NULL DEFAULT '',
          priority TEXT NOT NULL DEFAULT 'normal',
          status TEXT NOT NULL DEFAULT 'pending',
          created_by_id INTEGER NOT NULL DEFAULT 0,
          created_by_name TEXT NOT NULL DEFAULT '',
          updated_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_system_group_missions_group_id ON system_group_missions (group_id);
        CREATE TABLE IF NOT EXISTS system_group_chat_messages (
          id SERIAL PRIMARY KEY,
          group_id INTEGER NOT NULL REFERENCES system_groups(id) ON DELETE CASCADE,
          sender_id INTEGER NOT NULL,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_is_supreme BOOLEAN NOT NULL DEFAULT FALSE,
          sender_is_leader BOOLEAN NOT NULL DEFAULT FALSE,
          text_content TEXT NOT NULL DEFAULT '',
          image_data TEXT,
          reply_to JSONB,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_system_group_chat_group_id ON system_group_chat_messages (group_id);
        CREATE TABLE IF NOT EXISTS clinic_groups (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          color TEXT NOT NULL DEFAULT 'rose',
          leader_id INTEGER,
          member_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
          notes TEXT NOT NULL DEFAULT '',
          created_by_id INTEGER NOT NULL DEFAULT 0,
          created_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS clinic_group_missions (
          id SERIAL PRIMARY KEY,
          group_id INTEGER NOT NULL REFERENCES clinic_groups(id) ON DELETE CASCADE,
          kind TEXT NOT NULL DEFAULT 'mission',
          title TEXT NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          due_date TEXT NOT NULL DEFAULT '',
          priority TEXT NOT NULL DEFAULT 'normal',
          status TEXT NOT NULL DEFAULT 'pending',
          created_by_id INTEGER NOT NULL DEFAULT 0,
          created_by_name TEXT NOT NULL DEFAULT '',
          updated_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_clinic_group_missions_group_id ON clinic_group_missions (group_id);
        CREATE TABLE IF NOT EXISTS clinic_group_chat_messages (
          id SERIAL PRIMARY KEY,
          group_id INTEGER NOT NULL REFERENCES clinic_groups(id) ON DELETE CASCADE,
          sender_id INTEGER NOT NULL,
          sender_name TEXT NOT NULL,
          sender_role TEXT NOT NULL,
          sender_is_supreme BOOLEAN NOT NULL DEFAULT FALSE,
          sender_is_leader BOOLEAN NOT NULL DEFAULT FALSE,
          text_content TEXT NOT NULL DEFAULT '',
          image_data TEXT,
          reply_to JSONB,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_clinic_group_chat_group_id ON clinic_group_chat_messages (group_id);
        CREATE TABLE IF NOT EXISTS audit_logs (
          id SERIAL PRIMARY KEY,
          actor_id INTEGER NOT NULL,
          actor_name TEXT NOT NULL,
          actor_role TEXT NOT NULL,
          category TEXT NOT NULL,
          action TEXT NOT NULL,
          action_label TEXT NOT NULL,
          target_type TEXT NOT NULL DEFAULT '',
          target_id INTEGER,
          target_name TEXT NOT NULL DEFAULT '',
          details TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_audit_logs_category ON audit_logs (category);
        CREATE TABLE IF NOT EXISTS system_audit_logs (
          id SERIAL PRIMARY KEY,
          actor_id INTEGER NOT NULL,
          actor_name TEXT NOT NULL,
          actor_role TEXT NOT NULL,
          category TEXT NOT NULL,
          action TEXT NOT NULL,
          action_label TEXT NOT NULL,
          target_type TEXT NOT NULL DEFAULT '',
          target_id INTEGER,
          target_name TEXT NOT NULL DEFAULT '',
          details TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_system_audit_logs_category ON system_audit_logs (category);
        CREATE TABLE IF NOT EXISTS clinic_audit_logs (
          id SERIAL PRIMARY KEY,
          actor_id INTEGER NOT NULL,
          actor_name TEXT NOT NULL,
          actor_role TEXT NOT NULL,
          category TEXT NOT NULL,
          action TEXT NOT NULL,
          action_label TEXT NOT NULL,
          target_type TEXT NOT NULL DEFAULT '',
          target_id INTEGER,
          target_name TEXT NOT NULL DEFAULT '',
          details TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_clinic_audit_logs_category ON clinic_audit_logs (category);
        CREATE TABLE IF NOT EXISTS student_warnings (
          id SERIAL PRIMARY KEY,
          student_id INTEGER NOT NULL,
          student_name TEXT NOT NULL,
          student_code TEXT NOT NULL DEFAULT '',
          unit TEXT NOT NULL DEFAULT 'general',
          severity TEXT NOT NULL DEFAULT 'warning',
          reason TEXT NOT NULL,
          required_action TEXT NOT NULL DEFAULT '',
          has_modification_period BOOLEAN NOT NULL DEFAULT FALSE,
          modification_deadline TEXT,
          status TEXT NOT NULL DEFAULT 'active',
          student_acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
          acknowledged_at TEXT,
          student_response TEXT NOT NULL DEFAULT '',
          issued_by_id INTEGER NOT NULL,
          issued_by_name TEXT NOT NULL,
          issued_by_role TEXT NOT NULL,
          resolved_by_name TEXT,
          resolved_at TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_student_warnings_student_id ON student_warnings (student_id);
        CREATE TABLE IF NOT EXISTS system_settings (
          id INTEGER PRIMARY KEY DEFAULT 1,
          data JSONB NOT NULL DEFAULT '{}'::jsonb,
          updated_by_name TEXT NOT NULL DEFAULT '',
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS system_duty_schedule (
          student_id INTEGER PRIMARY KEY,
          days JSONB NOT NULL DEFAULT '{"sun":"","mon":"","tue":"","wed":"","thu":""}'::jsonb,
          notes TEXT NOT NULL DEFAULT '',
          updated_by_name TEXT NOT NULL DEFAULT '',
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS broadcast_teams (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          department TEXT NOT NULL DEFAULT 'النشاط الطلابي',
          schedule_day TEXT NOT NULL DEFAULT 'الأحد',
          color TEXT NOT NULL DEFAULT 'teal',
          leader_id INTEGER,
          members_json JSONB NOT NULL DEFAULT '[]'::jsonb,
          notes TEXT NOT NULL DEFAULT '',
          created_by_id INTEGER NOT NULL DEFAULT 1,
          created_by_name TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
      `);
      const countRes = await p.query('SELECT COUNT(*)::int AS cnt FROM users');
      if (countRes.rows[0].cnt === 0) {
        const seed = createInitialData();
        for (const u of seed.users) {
          await p.query(
            `INSERT INTO users (member_code, login_code, username, full_name, password_hash, role, unit, title, phone, grade_or_dept, points, is_active, permissions)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)`,
            [u.memberCode, u.loginCode, u.username, u.fullName, u.passwordHash, u.role, u.unit, u.title || '', u.phone, u.gradeOrDept, u.points, u.isActive, JSON.stringify(u.permissions)]
          );
        }
        for (const a of seed.activities) {
          await p.query(
            `INSERT INTO activities (title, unit, category, description, event_date, event_time, location, target_audience, status, officer_ready, officer_note, created_by_id, created_by_name, approved_by_name, participants_count)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
            [a.title, a.unit, a.category, a.description, a.eventDate, a.eventTime, a.location, a.targetAudience, a.status, a.officerReady, a.officerNote, a.createdById, a.createdByName, a.approvedByName, a.participantsCount]
          );
        }
        for (const b of seed.broadcasts) {
          await p.query(
            `INSERT INTO broadcasts (title, department, air_date, air_time, theme, presenters, supervisor_name, status, officer_checked, review_note, segments)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)`,
            [b.title, b.department || 'النشاط الطلابي', b.airDate, b.airTime, b.theme, b.presenters, b.supervisorName, b.status, b.officerChecked, b.reviewNote || '', JSON.stringify(b.segments)]
          );
        }
        for (const d of seed.directives) {
          await p.query(
            `INSERT INTO directives (title, content, target_unit, priority, issued_by_id, issued_by_name, issued_by_role, acknowledged_by_ids)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
            [d.title, d.content, d.targetUnit, d.priority, d.issuedById || 1, d.issuedByName, d.issuedByRole, JSON.stringify(d.acknowledgedByIds || [1])]
          );
        }
      } else {
        await p.query(
          "UPDATE broadcasts SET air_date = $1 WHERE title = 'إذاعة الانضباط والهمة العالية' AND air_date = '2026-11-17'",
          [getTomorrowHijriDate()]
        );
      }

      // Seed isolated System branch ('النظام') with ONLY Founding President عبدالرحمن نسيم
      const sysUsersCountRes = await p.query('SELECT COUNT(*)::int AS cnt FROM system_users');
      const sysPresident = buildSystemBranchSeedUser();
      if (Number(sysUsersCountRes.rows[0]?.cnt || 0) === 0) {
        await p.query(
          `INSERT INTO system_users (member_code, login_code, username, full_name, password_hash, role, unit, title, phone, grade_or_dept, points, is_active, permissions)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
           ON CONFLICT (username) DO NOTHING`,
          [
            sysPresident.memberCode,
            sysPresident.loginCode,
            sysPresident.username,
            sysPresident.fullName,
            sysPresident.passwordHash,
            sysPresident.role,
            sysPresident.unit,
            sysPresident.title,
            sysPresident.phone,
            sysPresident.gradeOrDept,
            sysPresident.points,
            sysPresident.isActive,
            JSON.stringify(sysPresident.permissions || ALL_PERMISSIONS),
          ]
        );
      } else {
        const existingSysPres = await p.query(
          "SELECT id, login_code, is_active FROM system_users WHERE username = 'president' LIMIT 1"
        );
        if (existingSysPres.rows.length === 0) {
          await p.query(
            `INSERT INTO system_users (member_code, login_code, username, full_name, password_hash, role, unit, title, phone, grade_or_dept, points, is_active, permissions)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
             ON CONFLICT DO NOTHING`,
            [
              sysPresident.memberCode,
              sysPresident.loginCode,
              sysPresident.username,
              sysPresident.fullName,
              sysPresident.passwordHash,
              sysPresident.role,
              sysPresident.unit,
              sysPresident.title,
              sysPresident.phone,
              sysPresident.gradeOrDept,
              sysPresident.points,
              sysPresident.isActive,
              JSON.stringify(sysPresident.permissions || ALL_PERMISSIONS),
            ]
          );
        } else {
          const row = existingSysPres.rows[0];
          if (!row.login_code || !String(row.login_code).trim()) {
            await p.query('UPDATE system_users SET login_code = $1 WHERE id = $2', [sysPresident.loginCode, row.id]);
          }
          if (!row.is_active) {
            await p.query('UPDATE system_users SET is_active = TRUE WHERE id = $1', [row.id]);
          }
        }
      }

      // Seed isolated Health Clinic branch ('العيادة الصحية') with ONLY Founding President عبدالرحمن نسيم
      const clinicUsersCountRes = await p.query('SELECT COUNT(*)::int AS cnt FROM clinic_users');
      if (Number(clinicUsersCountRes.rows[0]?.cnt || 0) === 0) {
        await p.query(
          `INSERT INTO clinic_users (member_code, login_code, username, full_name, password_hash, role, unit, title, phone, grade_or_dept, points, is_active, permissions)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
           ON CONFLICT (username) DO NOTHING`,
          [
            sysPresident.memberCode,
            sysPresident.loginCode,
            sysPresident.username,
            sysPresident.fullName,
            sysPresident.passwordHash,
            sysPresident.role,
            sysPresident.unit,
            sysPresident.title,
            sysPresident.phone,
            sysPresident.gradeOrDept,
            sysPresident.points,
            sysPresident.isActive,
            JSON.stringify(sysPresident.permissions || ALL_PERMISSIONS),
          ]
        );
      } else {
        const existingClinicPres = await p.query(
          "SELECT id, login_code, is_active FROM clinic_users WHERE username = 'president' LIMIT 1"
        );
        if (existingClinicPres.rows.length === 0) {
          await p.query(
            `INSERT INTO clinic_users (member_code, login_code, username, full_name, password_hash, role, unit, title, phone, grade_or_dept, points, is_active, permissions)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
             ON CONFLICT DO NOTHING`,
            [
              sysPresident.memberCode,
              sysPresident.loginCode,
              sysPresident.username,
              sysPresident.fullName,
              sysPresident.passwordHash,
              sysPresident.role,
              sysPresident.unit,
              sysPresident.title,
              sysPresident.phone,
              sysPresident.gradeOrDept,
              sysPresident.points,
              sysPresident.isActive,
              JSON.stringify(sysPresident.permissions || ALL_PERMISSIONS),
            ]
          );
        } else {
          const row = existingClinicPres.rows[0];
          if (!row.login_code || !String(row.login_code).trim()) {
            await p.query('UPDATE clinic_users SET login_code = $1 WHERE id = $2', [sysPresident.loginCode, row.id]);
          }
          if (!row.is_active) {
            await p.query('UPDATE clinic_users SET is_active = TRUE WHERE id = $1', [row.id]);
          }
        }
      }

      await p.query(`
        CREATE TABLE IF NOT EXISTS app_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL DEFAULT ''
        );
      `);
      const metaV2 = await p.query("SELECT value FROM app_meta WHERE key = 'permissions_v2_upgraded' LIMIT 1");
      if (metaV2.rows.length === 0) {
        const legacySix = [
          'manage_directory',
          'manage_broadcasts',
          'manage_activities',
          'manage_discipline',
          'review_submissions',
          'issue_directives',
        ];
        const mgmtUsers = await p.query(
          "SELECT id, role, permissions FROM users WHERE role IN ('president', 'vice_president')"
        );
        for (const row of mgmtUsers.rows) {
          let existingPerms = null;
          if (Array.isArray(row.permissions)) {
            existingPerms = row.permissions;
          } else if (typeof row.permissions === 'string') {
            try {
              const parsedPerms = JSON.parse(row.permissions);
              if (Array.isArray(parsedPerms)) existingPerms = parsedPerms;
            } catch {
              existingPerms = null;
            }
          }
          if (!existingPerms || legacySix.every((perm) => existingPerms.includes(perm))) {
            const merged = Array.from(new Set([...(existingPerms || []), ...ALL_PERMISSIONS]));
            await p.query('UPDATE users SET permissions = $1::jsonb WHERE id = $2', [
              JSON.stringify(merged),
              row.id,
            ]);
          }
        }
        await p.query(
          "INSERT INTO app_meta (key, value) VALUES ('permissions_v2_upgraded', '1') ON CONFLICT (key) DO NOTHING"
        );
      }

      const metaV3 = await p.query("SELECT value FROM app_meta WHERE key = 'permissions_v3_upgraded' LIMIT 1");
      if (metaV3.rows.length === 0) {
        const v2Twelve = [
          'manage_directory',
          'manage_broadcasts',
          'manage_activities',
          'manage_reports',
          'manage_groups',
          'manage_discipline',
          'award_badges',
          'manage_certificates',
          'manage_wheel',
          'review_submissions',
          'issue_directives',
          'moderate_chat',
        ];
        const sysResV3 = await p.query('SELECT data FROM system_settings WHERE id = 1 LIMIT 1');
        const normSettingsV3 = normalizeSystemSettings(sysResV3.rows[0]?.data);
        const allPgUsers = await p.query("SELECT id, username, role, unit, permissions FROM users WHERE unit <> 'exempt'");
        for (const row of allPgUsers.rows) {
          let base = [...(DEFAULT_ROLE_PERMISSIONS[row.role] || [])];
          if (Array.isArray(row.permissions)) {
            base = row.permissions;
          } else if (typeof row.permissions === 'string') {
            try {
              const parsedPerms = JSON.parse(row.permissions);
              if (Array.isArray(parsedPerms)) base = parsedPerms;
            } catch {
              // keep default
            }
          }
          const next = new Set(base);
          if (
            row.username === 'president' ||
            ((row.role === 'president' || row.role === 'vice_president') && v2Twelve.every((perm) => next.has(perm)))
          ) {
            for (const perm of ALL_PERMISSIONS) next.add(perm);
          } else {
            if (next.has('manage_broadcasts')) {
              next.add('manage_broadcast_teams');
              next.add('manage_broadcast_attendance');
            }
            if (next.has('manage_discipline') || next.has('issue_directives')) {
              next.add('manage_warnings');
            }
            if (next.has('manage_reports')) {
              next.add('view_monitoring');
            }
            if (row.role === 'teacher' || row.role === 'president') {
              next.add('view_audit_logs');
            }
            if (next.has('award_badges')) {
              next.add('view_leaderboard');
            }
            if (isMgmt(row.role, normSettingsV3)) {
              next.add('view_leaderboard');
              next.add('manage_settings');
            }
          }
          await p.query('UPDATE users SET permissions = $1::jsonb WHERE id = $2', [
            JSON.stringify(Array.from(next)),
            row.id,
          ]);
        }
        await p.query(
          "INSERT INTO app_meta (key, value) VALUES ('permissions_v3_upgraded', '1') ON CONFLICT (key) DO NOTHING"
        );
      }

      const metaBroadcastCat = await p.query(
        "SELECT value FROM app_meta WHERE key = 'broadcast_catalog_v1_upgraded' LIMIT 1"
      );
      if (metaBroadcastCat.rows.length === 0) {
        const sysRes = await p.query('SELECT data FROM system_settings WHERE id = 1 LIMIT 1');
        if (sysRes.rows[0]?.data) {
          const cur = normalizeSystemSettings(sysRes.rows[0].data);
          let changed = false;
          const units = [...cur.unitDefinitions];
          const bIdx = units.findIndex((u) => u.key === 'broadcast');
          if (bIdx === -1) {
            units.splice(Math.min(2, units.length), 0, { key: 'broadcast', label: 'لجنة الإذاعة المدرسية' });
            changed = true;
          } else if (units[bIdx].label === 'الإذاعة' || units[bIdx].label === 'الإذاعة المدرسية') {
            units[bIdx] = { ...units[bIdx], label: 'لجنة الإذاعة المدرسية' };
            changed = true;
          }
          const roles = [...cur.roleDefinitions];
          if (!roles.some((r) => r.key === 'broadcast_member')) {
            const insertAt = Math.max(0, roles.findIndex((r) => r.key === 'student'));
            roles.splice(insertAt + 1, 0, {
              key: 'broadcast_member',
              label: 'فرد (إذاعة مدرسية)',
              isManagement: false,
            });
            changed = true;
          }
          if (changed) {
            const nextSettings = normalizeSystemSettings({ ...cur, unitDefinitions: units, roleDefinitions: roles });
            await p.query('UPDATE system_settings SET data = $1::jsonb WHERE id = 1', [JSON.stringify(nextSettings)]);
          }
        }
        await p.query(
          "INSERT INTO app_meta (key, value) VALUES ('broadcast_catalog_v1_upgraded', '1') ON CONFLICT (key) DO NOTHING"
        );
      }
    })().catch((err) => {
      dbInitPromise = null;
      console.error('Database initialization error:', err);
      throw err;
    });
  }
  return dbInitPromise;
}

const mapUser = (r) => ({
  id: r.id,
  memberCode: r.member_code,
  loginCode: r.login_code,
  username: r.username,
  fullName: r.full_name,
  passwordHash: r.password_hash,
  role: r.role,
  unit: r.unit,
  title: r.title || '',
  phone: r.phone,
  gradeOrDept: r.grade_or_dept,
  points: Number(r.points || 0),
  isActive: Boolean(r.is_active),
  permissions: Array.isArray(r.permissions)
    ? r.permissions
    : DEFAULT_ROLE_PERMISSIONS[r.role] || [],
  badges: parseBadgesJson(r.badges_json ?? r.badges),
  createdAt: new Date(r.created_at).toISOString(),
});

const mapActivity = (r) => ({
  id: r.id,
  title: r.title,
  unit: r.unit,
  category: r.category,
  description: r.description || '',
  eventDate: r.event_date,
  eventTime: r.event_time,
  location: r.location || '',
  targetAudience: r.target_audience || '',
  status: r.status,
  officerReady: Boolean(r.officer_ready),
  officerNote: r.officer_note || '',
  createdById: Number(r.created_by_id || 0),
  createdByName: r.created_by_name || '',
  approvedByName: r.approved_by_name || null,
  participantsCount: Number(r.participants_count || 0),
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const mapTask = (r) => ({
  id: r.id,
  title: r.title,
  unit: r.unit,
  activityId: r.activity_id !== null && r.activity_id !== undefined ? Number(r.activity_id) : null,
  assignedToId: r.assigned_to_id !== null && r.assigned_to_id !== undefined ? Number(r.assigned_to_id) : null,
  assignedToName: r.assigned_to_name || '',
  createdByName: r.created_by_name || '',
  dueDate: r.due_date,
  priority: r.priority || 'normal',
  status: r.status || 'pending',
  notes: r.notes || '',
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const mapBroadcast = (r) => ({
  id: r.id,
  title: r.title,
  department: r.department || 'النشاط الطلابي',
  airDate: r.air_date,
  airTime: r.air_time,
  theme: r.theme || '',
  presenters: r.presenters || '',
  supervisorName: r.supervisor_name || '',
  teamId: r.team_id !== null && r.team_id !== undefined ? Number(r.team_id) : null,
  teamName: r.team_name || '',
  status: r.status,
  officerChecked: Boolean(r.officer_checked),
  reviewNote: r.review_note || '',
  segments: r.segments || {},
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const BROADCAST_ABSENCE_PENALTY = 3;
const BROADCAST_SEGMENT_OPTIONS = [
  { key: 'intro', label: 'المقدمة' },
  { key: 'quran', label: 'القرآن الكريم' },
  { key: 'hadith', label: 'الحديث الشريف' },
  { key: 'morningWord', label: 'كلمة الصباح' },
  { key: 'didYouKnow', label: 'هل تعلم' },
  { key: 'closing', label: 'الخاتمة' },
];

const mapBroadcastParticipation = (r) => ({
  id: r.id,
  broadcastId: Number(r.broadcast_id),
  broadcastTitle: r.broadcast_title,
  broadcastAirDate: r.broadcast_air_date || '',
  studentId: Number(r.student_id),
  studentName: r.student_name,
  studentCode: r.student_code || '',
  studentUnit: r.student_unit || 'general',
  segmentKey: r.segment_key,
  segmentLabel: r.segment_label,
  attendanceStatus: r.attendance_status || 'registered',
  deductedPoints: Number(r.deducted_points || 0),
  disciplineLogId: r.discipline_log_id !== null && r.discipline_log_id !== undefined ? Number(r.discipline_log_id) : null,
  markedByName: r.marked_by_name || null,
  markedAt: r.marked_at || null,
  appliedDate: r.applied_date || '',
  transferredFromId: r.transferred_from_id !== null && r.transferred_from_id !== undefined ? Number(r.transferred_from_id) : null,
  transferredFromName: r.transferred_from_name || null,
  transferredToTeamName: r.transferred_to_team_name || null,
  transferredAt: r.transferred_at || null,
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
});

const getRiyadhTodayDate = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Riyadh' }).format(new Date());

const evaluateBroadcastParticipationState = (user, allBroadcasts, allParticipations, settings) => {
  const todayDate = getRiyadhTodayDate();
  const isBroadcastUnit = user.unit === 'broadcast' || isBroadcastRestrictedMember(user, settings);
  const orderedBroadcasts = [...allBroadcasts].sort((a, b) => a.id - b.id);
  const indexById = new Map();
  orderedBroadcasts.forEach((b, idx) => indexById.set(b.id, idx));

  const userParticipations = [...allParticipations]
    .filter((p) => p.studentId === user.id)
    .sort((a, b) => b.id - a.id);
  const lastParticipation = userParticipations[0] || null;

  let daysRemaining = 0;
  let broadcastsRemaining = 0;
  let globalBlockedReason = null;

  if (lastParticipation) {
    if (isBroadcastUnit) {
      const lastDay = String(lastParticipation.appliedDate || String(lastParticipation.createdAt || '').slice(0, 10)).slice(0, 10);
      const msDiff = Date.parse(`${todayDate}T00:00:00Z`) - Date.parse(`${lastDay}T00:00:00Z`);
      const daysElapsed = Number.isFinite(msDiff) ? Math.floor(msDiff / 86_400_000) : 0;
      if (daysElapsed < 2) {
        daysRemaining = Math.max(1, 2 - Math.max(0, daysElapsed));
        globalBlockedReason =
          daysRemaining === 1
            ? 'يحق لأعضاء قسم الإذاعة المدرسية التقديم مرة كل يومين — متبقٍّ يوم واحد على إتاحة التقديم التالي.'
            : 'يحق لأعضاء قسم الإذاعة المدرسية التقديم مرة كل يومين — متبقٍّ يومان على إتاحة التقديم التالي.';
      }
    } else {
      const lastIdx = indexById.get(lastParticipation.broadcastId);
      if (lastIdx !== undefined) {
        const latestIdx = Math.max(0, orderedBroadcasts.length - 1);
        const passed = Math.max(0, latestIdx - lastIdx);
        if (passed < 3) {
          broadcastsRemaining = 3 - passed;
        }
      } else {
        const countAfter = orderedBroadcasts.filter((b) => b.id > lastParticipation.broadcastId).length;
        if (countAfter < 3) {
          broadcastsRemaining = 3 - countAfter;
        }
      }
    }
  }

  const unairedBroadcasts = [...allBroadcasts]
    .filter((b) => b.status !== 'aired')
    .sort((a, b) => b.id - a.id);

  const upcomingBroadcasts = unairedBroadcasts.map((b) => {
    const booked = allParticipations
      .filter((p) => p.broadcastId === b.id)
      .map((p) => ({
        segmentKey: p.segmentKey,
        segmentLabel: p.segmentLabel,
        studentId: p.studentId,
        studentName: p.studentName,
        attendanceStatus: p.attendanceStatus,
      }));

    let eligibleForUser = true;
    let blockReason = null;

    const alreadyInBroadcast = booked.some((item) => item.studentId === user.id);
    if (alreadyInBroadcast) {
      eligibleForUser = false;
      blockReason = 'لقد قمت بالتقديم مسبقاً في هذه الإذاعة';
    } else if (isBroadcastUnit) {
      if (globalBlockedReason) {
        eligibleForUser = false;
        blockReason = globalBlockedReason;
      }
    } else if (lastParticipation) {
      const targetIdx = indexById.get(b.id);
      const lastIdx = indexById.get(lastParticipation.broadcastId);
      if (targetIdx !== undefined && lastIdx !== undefined) {
        const diff = Math.abs(targetIdx - lastIdx);
        if (diff < 3) {
          const rem = 3 - diff;
          eligibleForUser = false;
          blockReason = `يحق للفرد التقديم مرة واحدة كل 3 إذاعات — متبقٍّ ${rem} ${rem === 1 ? 'إذاعة' : 'إذاعات'} بعد آخر مشاركة لك`;
        }
      } else {
        const countAfter = orderedBroadcasts.filter((item) => item.id > lastParticipation.broadcastId).length;
        if (countAfter < 3) {
          const rem = 3 - countAfter;
          eligibleForUser = false;
          blockReason = `يحق للفرد التقديم مرة واحدة كل 3 إذاعات — متبقٍّ ${rem} ${rem === 1 ? 'إذاعة' : 'إذاعات'}`;
        }
      }
    }

    return {
      id: b.id,
      title: b.title,
      department: b.department || 'النشاط الطلابي',
      airDate: b.airDate,
      airTime: b.airTime,
      theme: b.theme,
      status: b.status,
      bookedSegments: booked,
      eligibleForUser,
      blockReason,
    };
  });

  const canApplyAny =
    upcomingBroadcasts.some((b) => b.eligibleForUser) ||
    (upcomingBroadcasts.length === 0 && !globalBlockedReason && broadcastsRemaining === 0);

  const ruleTitle = isBroadcastUnit
    ? 'نظام قسم الإذاعة المدرسية: تقديم فقرة واحدة كل يومين'
    : 'نظام الأفراد: تقديم فقرة واحدة كل 3 إذاعات';

  let cooldownDetail = '';
  if (isBroadcastUnit) {
    cooldownDetail = globalBlockedReason
      ? globalBlockedReason
      : 'التقديم متاح لك الآن لاختيار إحدى الفقرات المتاحة في الإذاعات غير المنفذة.';
  } else {
    const anyEligible = upcomingBroadcasts.some((b) => b.eligibleForUser);
    if (anyEligible || broadcastsRemaining === 0) {
      cooldownDetail = 'التقديم متاح لك الآن لاختيار فقرة واحدة في الإذاعات التي لم تُنفذ بعد.';
    } else {
      cooldownDetail = `لقد شاركت مؤخراً في «${lastParticipation?.broadcastTitle ?? ''}» — يتبقى ${broadcastsRemaining} ${
        broadcastsRemaining === 1 ? 'إذاعة' : 'إذاعات'
      } حتى يُفتح لك التقديم من جديد.`;
    }
  }

  return {
    upcomingBroadcasts,
    eligibility: {
      canApply: canApplyAny,
      isBroadcastUnit,
      ruleTitle,
      cooldownDetail,
      daysRemaining,
      broadcastsRemaining,
      lastParticipation,
    },
  };
};

const mapDiscipline = (r) => ({
  id: r.id,
  userId: r.user_id,
  userName: r.user_name,
  userCode: r.user_code,
  unit: r.unit,
  category: r.category,
  pointsDelta: Number(r.points_delta || 0),
  note: r.note || '',
  recordedById: Number(r.recorded_by_id || 0),
  recordedByName: r.recorded_by_name || '',
  logDate: r.log_date,
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const mapDirective = (r) => {
  let ack = r.acknowledged_by_ids;
  if (typeof ack === 'string') {
    try { ack = JSON.parse(ack); } catch { ack = []; }
  }
  return {
    id: r.id,
    title: r.title,
    content: r.content,
    targetUnit: r.target_unit || 'all',
    priority: r.priority || 'normal',
    issuedById: Number(r.issued_by_id || 0),
    issuedByName: r.issued_by_name || '',
    issuedByRole: r.issued_by_role || 'president',
    acknowledgedByIds: Array.isArray(ack) ? ack : [],
    createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
  };
};

const mapSubmission = (r) => ({
  id: r.id,
  studentId: r.student_id,
  studentName: r.student_name,
  studentCode: r.student_code,
  unit: r.unit,
  title: r.title,
  details: r.details || '',
  activityDate: r.activity_date,
  status: r.status,
  awardedPoints: Number(r.awarded_points || 0),
  adminNote: r.admin_note || '',
  reviewedByName: r.reviewed_by_name || null,
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const mapComplaint = (r) => ({
  id: r.id,
  reporterId: r.reporter_id,
  reporterName: r.reporter_name,
  targetStudentName: r.target_student_name,
  reason: r.reason,
  details: r.details || '',
  status: r.status,
  adminResponse: r.admin_response || '',
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const mapSuggestion = (r) => ({
  id: r.id,
  studentId: r.student_id,
  studentName: r.student_name,
  title: r.title,
  details: r.details || '',
  status: r.status,
  adminResponse: r.admin_response || '',
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const mapInitiative = (r) => ({
  id: Number(r.id),
  studentId: Number(r.student_id),
  studentName: String(r.student_name),
  studentCode: String(r.student_code || ''),
  unit: r.unit || 'general',
  title: String(r.title),
  category: String(r.category || 'تطوعية'),
  targetUnit: r.target_unit || 'general',
  resources: String(r.resources || ''),
  expectedImpact: String(r.expected_impact || ''),
  details: String(r.details || ''),
  status: r.status || 'pending',
  awardedPoints: Number(r.awarded_points || 0),
  adminNote: String(r.admin_note || ''),
  reviewedByName: r.reviewed_by_name ? String(r.reviewed_by_name) : null,
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
});

const mapProgramReport = (r) => ({
  id: r.id,
  reportType: normalizeReportType(r.report_type),
  schoolName: r.school_name,
  departmentName: r.department_name || 'النشاط الطلابي',
  title: r.title,
  field: r.field,
  executors: r.executors || '',
  participants: r.participants || '',
  location: r.location || '',
  duration: r.duration || '',
  executionDate: r.execution_date || '',
  beneficiaries: r.beneficiaries,
  beneficiariesCount: String(r.beneficiaries_count || '').trim() || 'جميع الطلاب',
  steps: Array.isArray(r.steps) ? r.steps : [],
  objectives: Array.isArray(r.objectives) ? r.objectives : [],
  images: Array.isArray(r.images) ? r.images : [],
  teacherTitle: r.teacher_title || '',
  teacherName: r.teacher_name || '',
  supervisorTitle: r.supervisor_title || '',
  supervisorName: r.supervisor_name || '',
  createdById: Number(r.created_by_id || 0),
  createdByName: r.created_by_name || '',
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : undefined,
});

const getPgUsersTable = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinic_users' : b === 'system' ? 'system_users' : 'users';
};
const getLocalUsersKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinicUsers' : b === 'system' ? 'systemUsers' : 'users';
};

const sanitizeUser = (u, viewer = null, settings = null, branch = 'activity') => {
  const { passwordHash: _, ...rest } = u;
  const resolvedBranch = normalizeSystemBranch(branch);
  const secondary = isSecondaryBranch(resolvedBranch);
  const pointsRestricted =
    secondary ||
    isExemptUnit(u) ||
    isBroadcastRestrictedMember(u, settings);
  const pub = {
    ...rest,
    points: pointsRestricted ? 0 : Number(u.points || 0),
    badges: pointsRestricted ? [] : parseBadgesJson(u.badges),
    permissions:
      isSupremePresident(u)
        ? [...ALL_PERMISSIONS]
        : !secondary && isExemptUnit(u)
          ? [...EXEMPT_PERMISSIONS]
          : (() => {
              const rawPerms = Array.isArray(u.permissions)
                ? u.permissions
                : DEFAULT_ROLE_PERMISSIONS[u.role] || [];
              if (resolvedBranch === 'clinic') {
                return rawPerms.filter((p) => CLINIC_BRANCH_PERMISSIONS.includes(p));
              }
              return resolvedBranch === 'system'
                ? rawPerms.filter((p) => SYSTEM_BRANCH_PERMISSIONS.includes(p))
                : rawPerms;
            })(),
  };
  if (!viewer) return pub;
  const viewerAll = canAccessDirectoryForBranch(viewer, resolvedBranch);
  const targetIsSupreme = isSupremePresident(u);
  const canSeeCode =
    u.id === viewer.id ||
    isSupremePresident(viewer) ||
    (viewerAll && !targetIsSupreme);
  return {
    ...pub,
    loginCode: canSeeCode ? pub.loginCode : '',
    permissions: viewerAll || u.id === viewer.id ? pub.permissions : undefined,
  };
};

async function findUserByLoginCode(code, branch = 'activity') {
  await ensureReady();
  const clean = normalizeLoginCode(code);
  if (!clean) return null;
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    const db = readLocal();
    const list = db[getLocalUsersKey(resolvedBranch)] || [];
    return (
      list.find(
        (u) =>
          normalizeLoginCode(u.loginCode) === clean ||
          String(u.memberCode || '').toLowerCase() === clean.toLowerCase()
      ) || null
    );
  }
  const tableName = getPgUsersTable(resolvedBranch);
  const r = await getPool().query(
    `SELECT * FROM ${tableName} WHERE TRIM(login_code) = $1 OR LOWER(TRIM(member_code)) = LOWER($1) LIMIT 1`,
    [clean]
  );
  return r.rows[0] ? mapUser(r.rows[0]) : null;
}

// ===== ذاكرة تخزين مؤقت داخل الخادم لتقليل سحب البيانات (Egress) من قاعدة البيانات =====
const SERVER_CACHE_TTL = {
  user: 60 * 1000,
  settings: 120 * 1000,
  reports: 5 * 60 * 1000,
  chat: 60 * 1000,
  chatPurge: 10 * 60 * 1000,
};
const _userCache = new Map();
const _settingsCache = new Map();
const _reportsCache = { rows: null, expiresAt: 0 };
const _chatListCache = new Map();
const _chatLastPurgeAt = new Map();

function invalidateUserCache(id, branch) {
  if (id === undefined || id === null) {
    _userCache.clear();
    return;
  }
  const numId = Number(id);
  if (branch) {
    _userCache.delete(`${normalizeSystemBranch(branch)}:${numId}`);
    return;
  }
  const suffix = `:${numId}`;
  for (const key of _userCache.keys()) {
    if (key.endsWith(suffix)) _userCache.delete(key);
  }
}

function invalidateSettingsCache(branch) {
  if (!branch) {
    _settingsCache.clear();
    return;
  }
  _settingsCache.delete(normalizeSystemBranch(branch));
}

function invalidateReportsCache() {
  _reportsCache.rows = null;
  _reportsCache.expiresAt = 0;
}

function invalidateChatCache(branch) {
  if (!branch) {
    _chatListCache.clear();
    return;
  }
  const prefix = `${normalizeSystemBranch(branch)}:`;
  for (const key of _chatListCache.keys()) {
    if (key.startsWith(prefix)) _chatListCache.delete(key);
  }
}

async function listProgramReportsCached() {
  if (!isNeon) {
    return readLocal().programReports || [];
  }
  const now = Date.now();
  if (_reportsCache.rows && now < _reportsCache.expiresAt) {
    return _reportsCache.rows;
  }
  const r = await getPool().query('SELECT * FROM program_reports ORDER BY id DESC');
  const mapped = r.rows.map(mapProgramReport);
  _reportsCache.rows = mapped;
  _reportsCache.expiresAt = now + SERVER_CACHE_TTL.reports;
  return mapped;
}

async function findUserById(id, branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  const numId = Number(id);
  if (!isNeon) {
    const db = readLocal();
    const list = db[getLocalUsersKey(resolvedBranch)] || [];
    return list.find((u) => u.id === numId) || null;
  }
  const cacheKey = `${resolvedBranch}:${numId}`;
  const cached = _userCache.get(cacheKey);
  if (cached && Date.now() < cached.expiresAt) {
    return cached.value ? { ...cached.value } : null;
  }
  const tableName = getPgUsersTable(resolvedBranch);
  const r = await getPool().query(`SELECT * FROM ${tableName} WHERE id = $1 LIMIT 1`, [numId]);
  const mapped = r.rows[0] ? mapUser(r.rows[0]) : null;
  _userCache.set(cacheKey, { value: mapped, expiresAt: Date.now() + SERVER_CACHE_TTL.user });
  return mapped ? { ...mapped } : null;
}

async function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return res.status(401).json({ error: 'يرجى تسجيل الدخول' });
  try {
    const payload = jwt.verify(auth.slice(7), JWT_SECRET);
    const branch = normalizeSystemBranch(payload.branch);
    const u = await findUserById(payload.userId, branch);
    if (!u || !u.isActive) return res.status(401).json({ error: 'الجلسة منتهية أو الحساب موقوف' });
    if (isSecondaryBranch(branch)) {
      const fullPath = `${req.baseUrl || ''}${req.path || ''}`;
      const allowedRe = branch === 'clinic' ? CLINIC_BRANCH_ALLOWED_PATH_RE : SYSTEM_BRANCH_ALLOWED_PATH_RE;
      if (!allowedRe.test(fullPath)) {
        return res.status(403).json({
          error: branch === 'clinic' ? 'هذا القسم غير متاح في فرع العيادة الصحية' : 'هذا القسم غير متاح في فرع النظام',
        });
      }
    }
    const sysSettings = await getSystemSettingsSafe(branch);
    req.authBranch = branch;
    req.user = sanitizeUser(u, null, sysSettings, branch);
    next();
  } catch {
    res.status(401).json({ error: 'رمز الجلسة غير صالح' });
  }
}

function requireMgmt(req, res, next) {
  if (!req.user || !isMgmt(req.user.role)) return res.status(403).json({ error: 'صلاحية للإدارة فقط' });
  next();
}

app.get('/api/health', async (_req, res) => {
  try {
    await ensureReady();
    res.json({ ok: true, database: isNeon ? 'neon-postgres' : 'local-json' });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LOCKOUT_MS = 5 * 60 * 1000;
const loginAttemptsMap = new Map();

function getLoginClientKey(req) {
  return String(req.ip || req.socket?.remoteAddress || 'unknown').trim() || 'unknown';
}

function formatArabicLockWait(seconds) {
  const mins = Math.max(1, Math.ceil(seconds / 60));
  if (mins === 1) return 'دقيقة واحدة';
  if (mins === 2) return 'دقيقتين';
  if (mins <= 10) return `${mins} دقائق`;
  return `${mins} دقيقة`;
}

function getLoginAttemptStatus(clientKey) {
  const now = Date.now();
  const entry = loginAttemptsMap.get(clientKey);
  if (!entry) {
    return {
      locked: false,
      retryAfterSeconds: 0,
      remainingAttempts: MAX_LOGIN_ATTEMPTS,
      maxAttempts: MAX_LOGIN_ATTEMPTS,
    };
  }
  if (entry.lockedUntil > now) {
    return {
      locked: true,
      retryAfterSeconds: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)),
      remainingAttempts: 0,
      maxAttempts: MAX_LOGIN_ATTEMPTS,
    };
  }
  if (entry.lockedUntil > 0 || now > entry.resetAt) {
    loginAttemptsMap.delete(clientKey);
    return {
      locked: false,
      retryAfterSeconds: 0,
      remainingAttempts: MAX_LOGIN_ATTEMPTS,
      maxAttempts: MAX_LOGIN_ATTEMPTS,
    };
  }
  return {
    locked: false,
    retryAfterSeconds: 0,
    remainingAttempts: Math.max(0, MAX_LOGIN_ATTEMPTS - entry.count),
    maxAttempts: MAX_LOGIN_ATTEMPTS,
  };
}

function recordFailedLoginAttempt(clientKey) {
  const now = Date.now();
  if (loginAttemptsMap.size > 2000) {
    for (const [k, v] of loginAttemptsMap.entries()) {
      if (now > v.resetAt && now > v.lockedUntil) {
        loginAttemptsMap.delete(k);
      }
    }
  }
  let entry = loginAttemptsMap.get(clientKey);
  if (!entry || entry.lockedUntil > 0 || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + LOGIN_ATTEMPT_WINDOW_MS, lockedUntil: 0 };
  }
  entry.count += 1;
  entry.resetAt = now + LOGIN_ATTEMPT_WINDOW_MS;
  if (entry.count >= MAX_LOGIN_ATTEMPTS) {
    entry.lockedUntil = now + LOGIN_LOCKOUT_MS;
    loginAttemptsMap.set(clientKey, entry);
    return {
      locked: true,
      retryAfterSeconds: Math.ceil(LOGIN_LOCKOUT_MS / 1000),
      remainingAttempts: 0,
      maxAttempts: MAX_LOGIN_ATTEMPTS,
    };
  }
  loginAttemptsMap.set(clientKey, entry);
  return {
    locked: false,
    retryAfterSeconds: 0,
    remainingAttempts: Math.max(0, MAX_LOGIN_ATTEMPTS - entry.count),
    maxAttempts: MAX_LOGIN_ATTEMPTS,
  };
}

function clearLoginAttempts(clientKey) {
  loginAttemptsMap.delete(clientKey);
}

app.get('/api/auth/login-status', (req, res) => {
  const clientKey = getLoginClientKey(req);
  res.json(getLoginAttemptStatus(clientKey));
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const clientKey = getLoginClientKey(req);
    const lockState = getLoginAttemptStatus(clientKey);
    if (lockState.locked) {
      res.setHeader('Retry-After', String(lockState.retryAfterSeconds));
      return res.status(429).json({
        error: `تم تجاوز الحد الأقصى لمحاولات إدخال الرمز (${MAX_LOGIN_ATTEMPTS} محاولات). يرجى الانتظار ${formatArabicLockWait(lockState.retryAfterSeconds)} قبل المحاولة مجدداً.`,
        ...lockState,
      });
    }

    const { code, portalType, branch: rawBranch } = req.body || {};
    const branch = normalizeSystemBranch(rawBranch);
    if (!String(code || '').trim()) return res.status(400).json({ error: 'يرجى إدخال رمز الدخول' });
    const u = await findUserByLoginCode(code, branch);
    if (!u) {
      const attempt = recordFailedLoginAttempt(clientKey);
      if (attempt.locked) {
        res.setHeader('Retry-After', String(attempt.retryAfterSeconds));
        return res.status(429).json({
          error: `تم استنفاد جميع محاولات إدخال الرمز (${MAX_LOGIN_ATTEMPTS} محاولات). تم إيقاف المحاولات مؤقتاً لمدة ${formatArabicLockWait(attempt.retryAfterSeconds)}.`,
          ...attempt,
        });
      }
      return res.status(401).json({
        error: `رمز الدخول غير صحيح — المتبقي ${attempt.remainingAttempts} من أصل ${MAX_LOGIN_ATTEMPTS} محاولات`,
        ...attempt,
      });
    }
    if (!u.isActive) return res.status(403).json({ error: 'الحساب موقوف حالياً' });
    const sysSettings = await getSystemSettingsSafe(branch);
    if (portalType === 'management' && !isMgmt(u.role, sysSettings)) {
      const attempt = recordFailedLoginAttempt(clientKey);
      if (attempt.locked) {
        res.setHeader('Retry-After', String(attempt.retryAfterSeconds));
        return res.status(429).json({
          error: `تم استنفاد جميع محاولات إدخال الرمز (${MAX_LOGIN_ATTEMPTS} محاولات). تم إيقاف المحاولات مؤقتاً لمدة ${formatArabicLockWait(attempt.retryAfterSeconds)}.`,
          ...attempt,
        });
      }
      return res.status(403).json({
        error: `هذا الرمز مخصص لبوابة الأفراد (الطلاب) — المتبقي ${attempt.remainingAttempts} محاولات`,
        ...attempt,
      });
    }
    if (portalType === 'member' && isMgmt(u.role, sysSettings)) {
      const attempt = recordFailedLoginAttempt(clientKey);
      if (attempt.locked) {
        res.setHeader('Retry-After', String(attempt.retryAfterSeconds));
        return res.status(429).json({
          error: `تم استنفاد جميع محاولات إدخال الرمز (${MAX_LOGIN_ATTEMPTS} محاولات). تم إيقاف المحاولات مؤقتاً لمدة ${formatArabicLockWait(attempt.retryAfterSeconds)}.`,
          ...attempt,
        });
      }
      return res.status(403).json({
        error: `هذا الرمز مخصص للإدارة والمعلمين. يرجى اختيار "دخول الإدارة" — المتبقي ${attempt.remainingAttempts} محاولات`,
        ...attempt,
      });
    }
    clearLoginAttempts(clientKey);
    const token = jwt.sign({ userId: u.id, username: u.username, role: u.role, branch }, JWT_SECRET, { expiresIn: '7d' });
    const portalLabel = portalType === 'management' ? 'بوابة الإدارة' : 'بوابة الأفراد';
    const branchLabel = BRANCH_LABELS[branch] || 'فرع النشاط الطلابي';
    await recordAuditLog(
      u,
      {
        category: 'auth',
        action: 'auth.login',
        actionLabel: 'تسجيل دخول إلى المنظومة',
        targetType: 'user',
        targetId: u.id,
        targetName: u.fullName,
        details: `الدخول عبر ${portalLabel} · ${branchLabel}`,
      },
      branch
    );
    res.json({ token, branch, user: sanitizeUser(u, null, sysSettings, branch) });
  } catch (err) {
    console.error('Login error:', err);
    const msg = err instanceof Error ? err.message : String(err || '');
    const code = err && typeof err === 'object' ? String(err.code || '') : '';
    const isQuota = code === '53000' || /exceeded the quota|quota/i.test(msg);
    const isDbConn = /ECONNREFUSED|ENOTFOUND|ETIMEDOUT|SSL|certificate|password authentication|database|connection terminated|timeout/i.test(msg);
    res.status(500).json({
      error: isQuota
        ? 'تم استهلاك حصة قاعدة البيانات المجانية، يرجى ترقية الخطة أو تغيير رابط DATABASE_URL أو انتظار التجديد الشهري'
        : isDbConn
          ? 'تعذر الاتصال بقاعدة البيانات حالياً، يرجى إعادة المحاولة بعد لحظات'
          : 'تعذر تسجيل الدخول',
    });
  }
});

app.post('/api/auth/register-member', (_req, res) => {
  res.status(403).json({ error: 'التسجيل الذاتي مغلق؛ تُضاف الحسابات من الإدارة فقط' });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  const branch = req.authBranch || 'activity';
  res.json({ branch, user: req.user });
});

app.get('/api/workspace', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const viewer = req.user;
    const sysSettings = await getSystemSettingsSafe('activity');
    const canSeeUsers =
      hasAllSixPerms(viewer) ||
      isMgmt(viewer.role, sysSettings) ||
      hasPerm(viewer, 'manage_activities') ||
      hasPerm(viewer, 'manage_discipline') ||
      hasPerm(viewer, 'manage_reports') ||
      hasPerm(viewer, 'view_monitoring') ||
      hasPerm(viewer, 'manage_warnings') ||
      hasPerm(viewer, 'manage_broadcast_teams') ||
      hasPerm(viewer, 'manage_broadcast_attendance') ||
      hasPerm(viewer, 'manage_groups') ||
      hasPerm(viewer, 'manage_certificates') ||
      hasPerm(viewer, 'manage_wheel') ||
      hasPerm(viewer, 'award_badges');
    const canSeeBroadcasts =
      hasPerm(viewer, 'manage_broadcasts') ||
      hasPerm(viewer, 'manage_broadcast_teams') ||
      hasPerm(viewer, 'manage_broadcast_attendance') ||
      hasPerm(viewer, 'manage_reports') ||
      hasPerm(viewer, 'view_monitoring');
    const isRestricted = isExemptUnit(viewer) || isBroadcastRestrictedMember(viewer, sysSettings);
    const canSeeDiscipline =
      !isRestricted && (hasPerm(viewer, 'manage_discipline') || hasPerm(viewer, 'manage_reports') || hasPerm(viewer, 'view_monitoring'));
    const canReviewSubs = hasPerm(viewer, 'review_submissions') || hasPerm(viewer, 'manage_reports') || hasPerm(viewer, 'view_monitoring');
    const canSeeReports = hasPerm(viewer, 'manage_reports') || hasPerm(viewer, 'view_monitoring');
    const canManageCerts = hasPerm(viewer, 'manage_certificates') || hasPerm(viewer, 'manage_reports') || hasPerm(viewer, 'view_monitoring');
    const canSeeWarnings = !isExemptUnit(viewer) && (canManageWarnings(viewer) || hasPerm(viewer, 'manage_reports') || hasPerm(viewer, 'view_monitoring'));
    const canSeeLeaderboard =
      !isRestricted && (isMgmt(viewer.role, sysSettings) || hasPerm(viewer, 'view_leaderboard') || hasPerm(viewer, 'award_badges'));

    if (!isNeon) {
      const db = readLocal();
      const visibleUsers = canSeeUsers ? db.users : db.users.filter((u) => u.id === viewer.id);
      const leaderboard = canSeeLeaderboard ? computeLeaderboard(db.users, db.submissions || [], sysSettings) : [];
      const myRank = canSeeLeaderboard ? (leaderboard.find((e) => e.id === viewer.id)?.rank ?? null) : null;
      return res.json({
        users: visibleUsers.map((u) => sanitizeUser(u, viewer, sysSettings, 'activity')),
        activities: db.activities,
        broadcasts: canSeeBroadcasts ? sortBroadcastsNewestFirst(db.broadcasts) : [],
        disciplineLogs: isRestricted ? [] : canSeeDiscipline ? db.disciplineLogs : db.disciplineLogs.filter((d) => d.userId === viewer.id),
        directives: db.directives,
        submissions: canReviewSubs ? db.submissions : isRestricted ? [] : db.submissions.filter((s) => s.studentId === viewer.id),
        complaints: isRestricted ? [] : canReviewSubs ? db.complaints : db.complaints.filter((c) => c.reporterId === viewer.id),
        suggestions: isRestricted ? [] : canReviewSubs ? db.suggestions : db.suggestions.filter((s) => s.studentId === viewer.id),
        initiatives: canReviewSubs ? (db.initiatives || []) : isRestricted ? [] : (db.initiatives || []).filter((i) => i.studentId === viewer.id),
        programReports: canSeeReports ? (db.programReports || []) : [],
        certificates: canManageCerts ? (db.certificates || []) : isRestricted ? [] : (db.certificates || []).filter((c) => c.studentId === viewer.id),
        warnings: isExemptUnit(viewer)
          ? []
          : canSeeWarnings
            ? (db.studentWarnings || [])
            : (db.studentWarnings || []).filter((w) => w.studentId === viewer.id),
        leaderboard: { entries: leaderboard, myRank, totalRanked: leaderboard.length, updatedAt: new Date().toISOString() },
      });
    }
    const p = getPool();
    const [uR, aR, bR, disR, dirR, subR, cmpR, sugR, iniR, repR, certR, warnR, lbUR, lbSubR] = await Promise.all([
      canSeeUsers ? p.query('SELECT * FROM users ORDER BY id ASC') : p.query('SELECT * FROM users WHERE id=$1', [viewer.id]),
      p.query('SELECT * FROM activities ORDER BY id DESC'),
      canSeeBroadcasts ? p.query('SELECT * FROM broadcasts ORDER BY air_date DESC, id DESC') : Promise.resolve({ rows: [] }),
      isRestricted
        ? Promise.resolve({ rows: [] })
        : canSeeDiscipline
          ? p.query('SELECT * FROM discipline_logs ORDER BY id DESC')
          : p.query('SELECT * FROM discipline_logs WHERE user_id=$1 ORDER BY id DESC', [viewer.id]),
      p.query('SELECT * FROM directives ORDER BY id DESC'),
      canReviewSubs
        ? p.query('SELECT * FROM submissions ORDER BY id DESC')
        : isRestricted
          ? Promise.resolve({ rows: [] })
          : p.query('SELECT * FROM submissions WHERE student_id=$1 ORDER BY id DESC', [viewer.id]),
      isRestricted
        ? Promise.resolve({ rows: [] })
        : canReviewSubs
          ? p.query('SELECT * FROM complaints ORDER BY id DESC')
          : p.query('SELECT * FROM complaints WHERE reporter_id=$1 ORDER BY id DESC', [viewer.id]),
      isRestricted
        ? Promise.resolve({ rows: [] })
        : canReviewSubs
          ? p.query('SELECT * FROM suggestions ORDER BY id DESC')
          : p.query('SELECT * FROM suggestions WHERE student_id=$1 ORDER BY id DESC', [viewer.id]),
      canReviewSubs
        ? p.query('SELECT * FROM initiatives ORDER BY id DESC')
        : isRestricted
          ? Promise.resolve({ rows: [] })
          : p.query('SELECT * FROM initiatives WHERE student_id=$1 ORDER BY id DESC', [viewer.id]),
      canSeeReports ? listProgramReportsCached() : Promise.resolve([]),
      canManageCerts
        ? p.query('SELECT * FROM certificates ORDER BY id DESC')
        : isRestricted
          ? Promise.resolve({ rows: [] })
          : p.query('SELECT * FROM certificates WHERE student_id=$1 ORDER BY id DESC', [viewer.id]),
      isExemptUnit(viewer)
        ? Promise.resolve({ rows: [] })
        : canSeeWarnings
          ? p.query('SELECT * FROM student_warnings ORDER BY id DESC')
          : p.query('SELECT * FROM student_warnings WHERE student_id=$1 ORDER BY id DESC', [viewer.id]),
      canSeeLeaderboard && !canSeeUsers
        ? p.query('SELECT id, member_code, full_name, role, unit, grade_or_dept, points, is_active, badges_json FROM users ORDER BY id ASC')
        : Promise.resolve({ rows: [] }),
      canSeeLeaderboard
        ? p.query("SELECT student_id, status FROM submissions WHERE status = 'approved'")
        : Promise.resolve({ rows: [] }),
    ]);
    const leaderboardUsers = canSeeUsers ? uR.rows : lbUR.rows;
    const leaderboard = canSeeLeaderboard ? computeLeaderboard(leaderboardUsers, lbSubR.rows, sysSettings) : [];
    const myRank = canSeeLeaderboard ? (leaderboard.find((e) => e.id === viewer.id)?.rank ?? null) : null;
    res.json({
      users: uR.rows.map((r) => sanitizeUser(mapUser(r), viewer, sysSettings, 'activity')),
      activities: aR.rows.map(mapActivity),
      broadcasts: sortBroadcastsNewestFirst(bR.rows.map(mapBroadcast)),
      disciplineLogs: disR.rows.map(mapDiscipline),
      directives: dirR.rows.map(mapDirective),
      submissions: subR.rows.map(mapSubmission),
      complaints: cmpR.rows.map(mapComplaint),
      suggestions: sugR.rows.map(mapSuggestion),
      initiatives: iniR.rows.map(mapInitiative),
      programReports: repR,
      certificates: certR.rows.map(mapCertificate),
      warnings: warnR.rows.map(mapStudentWarning),
      leaderboard: { entries: leaderboard, myRank, totalRanked: leaderboard.length, updatedAt: new Date().toISOString() },
    });
  } catch {
    res.status(500).json({ error: 'تعذر تحميل البيانات' });
  }
});

app.get('/api/dashboard/overview', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const viewer = req.user;
    if (isSecondaryBranch(branch)) {
      const [users, sysSettings, groups, chatMessagesCount] = await Promise.all([
        listAllUsersForGroups(branch),
        getSystemSettingsSafe(branch),
        listStudentGroupsDb(branch),
        countChatMessages(branch),
      ]);
      const activeMembersCount = users.filter((u) => u.isActive && !isMgmt(u.role, sysSettings)).length;
      const managementCount = users.filter((u) => u.isActive && isMgmt(u.role, sysSettings)).length;
      let pendingSubmissionsCount = 0;
      let openComplaintsCount = 0;
      if (branch === 'clinic') {
        if (!isNeon) {
          const db = readLocal();
          pendingSubmissionsCount = (db.clinicSubmissions || []).filter((s) => s.status === 'pending').length;
          openComplaintsCount = (db.clinicComplaints || []).filter((c) => c.status !== 'resolved').length;
        } else {
          const p = getPool();
          const [psRes, ocRes] = await Promise.all([
            p.query("SELECT COUNT(*)::int AS cnt FROM clinic_submissions WHERE status='pending'"),
            p.query("SELECT COUNT(*)::int AS cnt FROM clinic_complaints WHERE status <> 'resolved'"),
          ]);
          pendingSubmissionsCount = Number(psRes.rows[0]?.cnt || 0);
          openComplaintsCount = Number(ocRes.rows[0]?.cnt || 0);
        }
      }
      let recentDirectives = [];
      if (!isNeon) {
        const db = readLocal();
        const dirKey = getLocalDirectivesKey(branch);
        recentDirectives = (Array.isArray(db[dirKey]) ? db[dirKey] : []).slice(0, 5);
      } else {
        const dirTable = getPgDirectivesTable(branch);
        const dirRes = await getPool().query(`SELECT * FROM ${dirTable} ORDER BY id DESC LIMIT 5`);
        recentDirectives = dirRes.rows.map(mapDirective);
      }
      return res.json({
        stats: {
          totalUsers: users.length,
          activeMembersCount,
          managementCount,
          groupsCount: groups.length,
          chatMessagesCount,
          onlineUsersCount: getOnlineChatUsers(branch).length,
          activity1Count: 0,
          activity2Count: 0,
          broadcastsCount: 0,
          pendingApprovalsCount: 0,
          openTasksCount: 0,
          pendingSubmissionsCount,
          openComplaintsCount,
          newSuggestionsCount: 0,
          pendingInitiativesCount: 0,
        },
        pendingActivities: [],
        pendingBroadcasts: [],
        upcomingBroadcasts: [],
        recentDirectives,
        myTasks: [],
        recentDiscipline: [],
      });
    }
    const canSeeBroadcasts = hasPerm(viewer, 'manage_broadcasts') || hasPerm(viewer, 'manage_broadcast_attendance');
    let users, activities, tasks, broadcasts, disciplineLogs, directives, submissions, complaints, suggestions, initiatives;

    if (!isNeon) {
      const db = readLocal();
      users = db.users;
      activities = db.activities;
      tasks = db.tasks || [];
      broadcasts = sortBroadcastsNewestFirst(db.broadcasts);
      disciplineLogs = db.disciplineLogs;
      directives = db.directives;
      submissions = db.submissions;
      complaints = db.complaints;
      suggestions = db.suggestions;
      initiatives = db.initiatives || [];
    } else {
      const p = getPool();
      const [uR, aR, tR, bR, disR, dirR, subR, cmpR, sugR, iniR] = await Promise.all([
        p.query('SELECT * FROM users ORDER BY id ASC'),
        p.query('SELECT * FROM activities ORDER BY event_date ASC, id DESC'),
        p.query('SELECT * FROM tasks ORDER BY id DESC'),
        canSeeBroadcasts ? p.query('SELECT * FROM broadcasts ORDER BY air_date DESC, id DESC') : Promise.resolve({ rows: [] }),
        p.query('SELECT * FROM discipline_logs ORDER BY id DESC'),
        p.query('SELECT * FROM directives ORDER BY id DESC'),
        p.query('SELECT * FROM submissions ORDER BY id DESC'),
        p.query('SELECT * FROM complaints ORDER BY id DESC'),
        p.query('SELECT * FROM suggestions ORDER BY id DESC'),
        p.query('SELECT * FROM initiatives ORDER BY id DESC'),
      ]);
      users = uR.rows.map(mapUser);
      activities = aR.rows.map(mapActivity);
      tasks = tR.rows.map(mapTask);
      broadcasts = sortBroadcastsNewestFirst(bR.rows.map(mapBroadcast));
      disciplineLogs = disR.rows.map(mapDiscipline);
      directives = dirR.rows.map(mapDirective);
      submissions = subR.rows.map(mapSubmission);
      complaints = cmpR.rows.map(mapComplaint);
      suggestions = sugR.rows.map(mapSuggestion);
      initiatives = iniR.rows.map(mapInitiative);
    }

    const sysSettings = await getSystemSettingsSafe();
    const activeMembersCount = users.filter((u) => u.isActive && !isMgmt(u.role, sysSettings)).length;
    const managementCount = users.filter((u) => u.isActive && isMgmt(u.role, sysSettings)).length;
    const pendingActivities = activities.filter((a) => a.status === 'pending_approval');
    const pendingBroadcasts = canSeeBroadcasts
      ? broadcasts.filter((b) => b.status === 'pending_approval')
      : [];

    res.json({
      stats: {
        totalUsers: users.length,
        activeMembersCount,
        managementCount,
        activity1Count: activities.filter((a) => a.unit === 'activity_1').length,
        activity2Count: activities.filter((a) => a.unit === 'activity_2').length,
        broadcastsCount: canSeeBroadcasts ? broadcasts.length : 0,
        pendingApprovalsCount: pendingActivities.length + pendingBroadcasts.length,
        openTasksCount: tasks.filter((t) => t.status !== 'completed').length,
        pendingSubmissionsCount: submissions.filter((s) => s.status === 'pending').length,
        openComplaintsCount: complaints.filter((c) => c.status !== 'resolved').length,
        newSuggestionsCount: suggestions.filter((s) => s.status === 'new').length,
        pendingInitiativesCount: initiatives.filter((i) => i.status === 'pending').length,
      },
      pendingActivities,
      pendingBroadcasts,
      upcomingBroadcasts: canSeeBroadcasts ? broadcasts.slice(0, 4) : [],
      recentDirectives: directives.slice(0, 5),
      myTasks: tasks.filter((t) => t.assignedToId === viewer.id || t.unit === viewer.unit).slice(0, 6),
      recentDiscipline:
        isExemptUnit(viewer) || isBroadcastRestrictedMember(viewer, sysSettings)
          ? []
          : !isMgmt(viewer.role, sysSettings)
            ? disciplineLogs.filter((d) => d.userId === viewer.id).slice(0, 5)
            : disciplineLogs.slice(0, 6),
    });
  } catch {
    res.status(500).json({ error: 'تعذر تحميل ملخص المنظومة' });
  }
});

app.get('/api/users', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const viewer = req.user;
    const sysSettings = await getSystemSettingsSafe(branch);
    const viewerAllPerms = canAccessDirectoryForBranch(viewer, branch);
    const canSeeUsers =
      isSecondaryBranch(branch)
        ? viewerAllPerms ||
          hasPerm(viewer, 'manage_groups') ||
          hasPerm(viewer, 'moderate_chat') ||
          (branch === 'system' && canManageDutySchedule(viewer, sysSettings)) ||
          (branch === 'clinic' && canAccessClinicSubmissions(viewer))
        : viewerAllPerms ||
          isMgmt(viewer.role, sysSettings) ||
          hasPerm(viewer, 'manage_activities') ||
          hasPerm(viewer, 'manage_discipline') ||
          hasPerm(viewer, 'manage_reports') ||
          hasPerm(viewer, 'view_monitoring') ||
          hasPerm(viewer, 'manage_warnings') ||
          hasPerm(viewer, 'manage_broadcast_teams') ||
          hasPerm(viewer, 'manage_broadcast_attendance') ||
          hasPerm(viewer, 'manage_groups') ||
          hasPerm(viewer, 'manage_certificates') ||
          hasPerm(viewer, 'manage_wheel') ||
          hasPerm(viewer, 'award_badges');

    if (!isNeon) {
      const db = readLocal();
      const sourceList = db[getLocalUsersKey(branch)] || [];
      const visibleUsers = canSeeUsers ? sourceList : sourceList.filter((u) => u.id === viewer.id);
      return res.json({ users: visibleUsers.map((u) => sanitizeUser(u, viewer, sysSettings, branch)) });
    }
    const p = getPool();
    const tableName = getPgUsersTable(branch);
    const r = canSeeUsers
      ? await p.query(`SELECT * FROM ${tableName} ORDER BY id ASC`)
      : await p.query(`SELECT * FROM ${tableName} WHERE id=$1`, [viewer.id]);
    res.json({ users: r.rows.map((row) => sanitizeUser(mapUser(row), viewer, sysSettings, branch)) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب قائمة الأفراد والقيادات' });
  }
});

app.post('/api/users', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canAccessDirectoryForBranch(actor, branch)) {
      return res.status(403).json({ error: 'الوصول إلى الأفراد والصلاحيات يتطلب صلاحية إدارة الأفراد والصلاحيات' });
    }
    const sysSettings = await getSystemSettingsSafe(branch);
    const allowedRoleKeys = new Set([
      ...ALLOWED_ROLES,
      ...sysSettings.roleDefinitions.map((r) => r.key),
    ]);
    const allowedUnitKeys = new Set(sysSettings.unitDefinitions.map((u) => u.key));
    const { fullName, loginCode, role, unit, title, phone, gradeOrDept, memberCode, username: requestedUsername, permissions } = req.body || {};
    const targetRole = allowedRoleKeys.has(role) ? role : 'student';

    const fallbackUnit = allowedUnitKeys.has('activity_1') ? 'activity_1' : (sysSettings.unitDefinitions[0]?.key || 'general');
    const rawUnit = unit || (targetRole === 'teacher' ? 'exempt' : fallbackUnit);
    const targetUnit = allowedUnitKeys.has(rawUnit) ? rawUnit : fallbackUnit;
    if (!isSecondaryBranch(branch) && targetUnit === 'exempt' && !EXEMPT_ALLOWED_ROLES.includes(targetRole)) {
      return res.status(400).json({ error: 'قسم مستثنى يقبل صفتي طالب أو أستاذ فقط' });
    }
    if (targetRole === 'president' && !isSupremePresident(actor)) {
      return res.status(403).json({ error: 'منح رتبة رئيس النشاط مخصص للرئيس عبدالرحمن نسيم فقط' });
    }
    const broadcastPhoneOptional =
      isSecondaryBranch(branch) || isBroadcastRestrictedMember({ role: targetRole, unit: targetUnit }, sysSettings);
    const cleanPhone = String(phone || '').trim();
    if (!String(fullName || '').trim() || !String(loginCode || '').trim() || (!broadcastPhoneOptional && !cleanPhone)) {
      return res.status(400).json({
        error: broadcastPhoneOptional
          ? 'يرجى إدخال الاسم الكامل ورمز الدخول'
          : 'يرجى إدخال الاسم الكامل ورقم الجوال ورمز الدخول',
      });
    }

    const cleanCode = normalizeLoginCode(loginCode);
    if (!cleanCode) return res.status(400).json({ error: 'يرجى إدخال رمز دخول صالح' });
    const targetIsMgmt = isMgmt(targetRole, sysSettings);
    const rand = Math.floor(1000 + Math.random() * 9000);
    const code = String(memberCode || '').trim() || `${targetIsMgmt ? 'USR' : 'STD'}-${rand}`;
    const reqUser = String(requestedUsername || '').trim().toLowerCase();
    const username = (reqUser && reqUser !== 'president') ? reqUser : `user_${cleanCode}`.toLowerCase();
    const hash = bcrypt.hashSync(cleanCode, 10);
    const parsedPerms =
      !isSecondaryBranch(branch) && targetUnit === 'exempt'
        ? [...EXEMPT_PERMISSIONS]
        : sanitizePermissions(permissions, branch) ||
          (branch === 'clinic'
            ? (targetIsMgmt ? [...CLINIC_BRANCH_PERMISSIONS] : [])
            : branch === 'system'
              ? (targetIsMgmt ? [...SYSTEM_BRANCH_PERMISSIONS] : [])
              : (DEFAULT_ROLE_PERMISSIONS[targetRole] ?? (targetIsMgmt ? [...ALL_PERMISSIONS] : [])));
    const initialPoints =
      isSecondaryBranch(branch)
        ? 0
        : targetIsMgmt && !broadcastPhoneOptional && targetUnit !== 'exempt'
          ? 90
          : 0;

    if (!isNeon) {
      const db = readLocal();
      const usersKey = getLocalUsersKey(branch);
      const targetList = (db[usersKey] = db[usersKey] || []);
      if (targetList.some((u) => normalizeLoginCode(u.loginCode) === cleanCode)) {
        return res.status(400).json({ error: 'رمز الدخول مستخدم مسبقاً' });
      }
      db.counters[usersKey] = (db.counters[usersKey] || 0) + 1;
      const created = {
        id: db.counters[usersKey],
        memberCode: code,
        loginCode: cleanCode,
        username,
        fullName: fullName.trim(),
        passwordHash: hash,
        role: targetRole,
        unit: targetUnit,
        title: String(title || '').trim(),
        phone: cleanPhone,
        gradeOrDept: String(gradeOrDept || '').trim(),
        points: initialPoints,
        isActive: true,
        permissions: parsedPerms,
        badges: [],
        createdAt: new Date().toISOString(),
      };
      targetList.push(created);
      writeLocal(db);
      await recordAuditLog(
        actor,
        {
          category: 'users',
          action: 'user.create',
          actionLabel: 'إضافة حساب جديد',
          targetType: 'user',
          targetId: created.id,
          targetName: created.fullName,
          details: `الرتبة: ${created.role} · القسم: ${created.unit}`,
        },
        branch
      );
      return res.status(201).json({ user: sanitizeUser(created, null, sysSettings, branch) });
    }

    const tableName = getPgUsersTable(branch);
    const exists = await getPool().query(`SELECT 1 FROM ${tableName} WHERE TRIM(login_code)=$1`, [cleanCode]);
    if (exists.rowCount > 0) return res.status(400).json({ error: 'رمز الدخول مستخدم مسبقاً' });

    const r = await getPool().query(
      `INSERT INTO ${tableName} (member_code, login_code, username, full_name, password_hash, role, unit, title, phone, grade_or_dept, points, is_active, permissions, badges_json)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,TRUE,$12::jsonb,'[]') RETURNING *`,
      [
        code, cleanCode, username, fullName.trim(), hash, targetRole, targetUnit,
        String(title || '').trim(), cleanPhone, String(gradeOrDept || '').trim(),
        initialPoints, JSON.stringify(parsedPerms),
      ]
    );
    const createdUser = sanitizeUser(mapUser(r.rows[0]), null, sysSettings, branch);
    await recordAuditLog(
      actor,
      {
        category: 'users',
        action: 'user.create',
        actionLabel: 'إضافة حساب جديد',
        targetType: 'user',
        targetId: createdUser.id,
        targetName: createdUser.fullName,
        details: `الرتبة: ${createdUser.role} · القسم: ${createdUser.unit}`,
      },
      branch
    );
    invalidateUserCache(createdUser.id, branch);
    res.status(201).json({ user: createdUser });
  } catch (e) {
    res.status(400).json({ error: e.message || 'تعذر إضافة الحساب' });
  }
});

app.patch('/api/users/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canAccessDirectoryForBranch(actor, branch)) {
      return res.status(403).json({ error: 'تعديل الأفراد والصلاحيات يتطلب صلاحية إدارة الأفراد والصلاحيات' });
    }

    const id = Number(req.params.id);
    const target = await findUserById(id, branch);
    if (!target) return res.status(404).json({ error: 'المستخدم غير موجود' });

    const { fullName, loginCode, role, unit, title, phone, gradeOrDept, points, isActive, permissions } = req.body || {};
    const actorIsSupreme = isSupremePresident(actor);
    const targetIsSupreme = isSupremePresident(target);

    if (targetIsSupreme) {
      if (!actorIsSupreme) {
        return res.status(403).json({ error: 'حساب الرئيس عبدالرحمن نسيم محمي ولا يمكن لأي رئيس أو مستخدم آخر تعديله' });
      }
      if ((role !== undefined && role !== 'president') || (unit !== undefined && unit !== target.unit) || isActive === false) {
        return res.status(403).json({ error: 'رتبة الرئيس عبدالرحمن نسيم ثابتة ولا يمكن خفضها أو إيقافها' });
      }
    }

    if (target.role === 'president' && !targetIsSupreme && !actorIsSupreme) {
      return res.status(403).json({ error: 'تعديل حسابات رؤساء النشاط مخصص للرئيس عبدالرحمن نسيم فقط' });
    }

    if (role === 'president' && !actorIsSupreme) {
      return res.status(403).json({ error: 'منح رتبة رئيس النشاط مخصص للرئيس عبدالرحمن نسيم فقط' });
    }
    const sysSettings = await getSystemSettingsSafe(branch);
    const allowedRoleKeys = new Set([
      ...ALLOWED_ROLES,
      ...sysSettings.roleDefinitions.map((r) => r.key),
    ]);
    const allowedUnitKeys = new Set([target.unit, ...sysSettings.unitDefinitions.map((u) => u.key)]);
    if (role && !allowedRoleKeys.has(role)) {
      return res.status(400).json({ error: 'رتبة غير صالحة' });
    }
    if (unit && !allowedUnitKeys.has(unit)) {
      return res.status(400).json({ error: 'قسم غير صالح' });
    }

    let cleanCode;
    if (loginCode !== undefined) {
      cleanCode = normalizeLoginCode(loginCode);
      if (!cleanCode) return res.status(400).json({ error: 'رمز الدخول لا يمكن أن يكون فارغاً' });
      const existingCode = await findUserByLoginCode(cleanCode, branch);
      if (existingCode && existingCode.id !== id) {
        return res.status(400).json({ error: 'رمز الدخول مستخدم لحساب آخر بالفعل' });
      }
    }
    const effectiveRole = !targetIsSupreme && role !== undefined ? role : target.role;
    const effectiveUnit = !targetIsSupreme && unit !== undefined ? unit : target.unit;
    if (!isSecondaryBranch(branch) && !targetIsSupreme && effectiveUnit === 'exempt' && !EXEMPT_ALLOWED_ROLES.includes(effectiveRole)) {
      return res.status(400).json({ error: 'قسم مستثنى يقبل صفتي طالب أو أستاذ فقط' });
    }
    const broadcastPhoneOptional =
      isSecondaryBranch(branch) || isBroadcastRestrictedMember({ role: effectiveRole, unit: effectiveUnit }, sysSettings);
    if (phone !== undefined && !String(phone).trim() && !broadcastPhoneOptional) {
      return res.status(400).json({ error: 'رقم الجوال مطلوب' });
    }

    const parsedPerms = targetIsSupreme
      ? [...ALL_PERMISSIONS]
      : !isSecondaryBranch(branch) && effectiveUnit === 'exempt'
        ? [...EXEMPT_PERMISSIONS]
        : sanitizePermissions(permissions, branch);
    const pointsRestrictedTarget =
      isSecondaryBranch(branch) ||
      (!targetIsSupreme &&
        (isExemptUnit({ unit: effectiveUnit }) ||
          isBroadcastRestrictedMember({ role: effectiveRole, unit: effectiveUnit }, sysSettings)));
    const safePoints = pointsRestrictedTarget
      ? 0
      : points !== undefined && Number.isFinite(Number(points))
        ? Math.max(0, Math.round(Number(points)))
        : undefined;

    if (!isNeon) {
      const db = readLocal();
      const usersKey = getLocalUsersKey(branch);
      const targetList = (db[usersKey] = db[usersKey] || []);
      const idx = targetList.findIndex((u) => u.id === id);
      if (idx === -1) return res.status(404).json({ error: 'المستخدم غير موجود' });
      const u = targetList[idx];
      if (fullName !== undefined && String(fullName).trim()) u.fullName = String(fullName).trim();
      if (cleanCode !== undefined) u.loginCode = cleanCode;
      if (title !== undefined) u.title = String(title).trim();
      if (phone !== undefined) u.phone = String(phone).trim();
      if (gradeOrDept !== undefined) u.gradeOrDept = String(gradeOrDept).trim();
      if (safePoints !== undefined) u.points = safePoints;
      if (!targetIsSupreme) {
        if (role !== undefined) u.role = role;
        if (unit !== undefined) u.unit = unit;
        if (isActive !== undefined) u.isActive = Boolean(isActive);
        if (parsedPerms !== undefined) u.permissions = parsedPerms;
      } else {
        u.permissions = [...ALL_PERMISSIONS];
      }
      writeLocal(db);
      {
        const changed = [];
        if (!isSecondaryBranch(branch) && safePoints !== undefined && safePoints !== target.points) changed.push(`النقاط: ${target.points} -> ${safePoints}`);
        if (role !== undefined && role !== target.role) changed.push(`الرتبة: ${target.role} -> ${role}`);
        if (parsedPerms !== undefined) changed.push('تحديث الصلاحيات');
        if (isActive !== undefined && Boolean(isActive) !== target.isActive) changed.push(isActive ? 'تفعيل الحساب' : 'تعطيل الحساب');
        if (cleanCode !== undefined && cleanCode !== target.loginCode) changed.push('تغيير رمز الدخول');
        await recordAuditLog(
          actor,
          {
            category: 'users',
            action: 'user.update',
            actionLabel: 'تعديل بيانات أو صلاحيات حساب',
            targetType: 'user',
            targetId: u.id,
            targetName: u.fullName,
            details: changed.length > 0 ? changed.join(' · ') : 'تحديث البيانات الأساسية',
          },
          branch
        );
      }
      return res.json({ user: sanitizeUser(u, null, sysSettings, branch) });
    }

    const tableName = getPgUsersTable(branch);
    const r = await getPool().query(
      `UPDATE ${tableName} SET
        full_name = COALESCE($1, full_name),
        login_code = COALESCE($2, login_code),
        role = COALESCE($3, role),
        unit = COALESCE($4, unit),
        title = COALESCE($5, title),
        phone = COALESCE($6, phone),
        grade_or_dept = COALESCE($7, grade_or_dept),
        points = COALESCE($8, points),
        is_active = COALESCE($9, is_active),
        permissions = COALESCE($10::jsonb, permissions)
       WHERE id = $11 RETURNING *`,
      [
        fullName !== undefined && String(fullName).trim() ? String(fullName).trim() : null,
        cleanCode ?? null,
        !targetIsSupreme && role !== undefined ? role : null,
        !targetIsSupreme && unit !== undefined ? unit : null,
        title !== undefined ? String(title).trim() : null,
        phone !== undefined ? String(phone).trim() : null,
        gradeOrDept !== undefined ? String(gradeOrDept).trim() : null,
        safePoints ?? null,
        !targetIsSupreme && isActive !== undefined ? Boolean(isActive) : null,
        !targetIsSupreme && parsedPerms !== undefined ? JSON.stringify(parsedPerms) : null,
        id,
      ]
    );
    const updatedUser = sanitizeUser(mapUser(r.rows[0]), null, sysSettings, branch);
    {
      const changed = [];
      if (!isSecondaryBranch(branch) && safePoints !== undefined && safePoints !== target.points) changed.push(`النقاط: ${target.points} -> ${safePoints}`);
      if (role !== undefined && role !== target.role) changed.push(`الرتبة: ${target.role} -> ${role}`);
      if (parsedPerms !== undefined) changed.push('تحديث الصلاحيات');
      if (isActive !== undefined && Boolean(isActive) !== target.isActive) changed.push(isActive ? 'تفعيل الحساب' : 'تعطيل الحساب');
      if (cleanCode !== undefined && cleanCode !== target.loginCode) changed.push('تغيير رمز الدخول');
      await recordAuditLog(
        actor,
        {
          category: 'users',
          action: 'user.update',
          actionLabel: 'تعديل بيانات أو صلاحيات حساب',
          targetType: 'user',
          targetId: updatedUser.id,
          targetName: updatedUser.fullName,
          details: changed.length > 0 ? changed.join(' · ') : 'تحديث البيانات الأساسية',
        },
        branch
      );
    }
    invalidateUserCache(updatedUser.id, branch);
    res.json({ user: updatedUser });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث الحساب' });
  }
});

app.post('/api/users/bulk-active', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canAccessDirectoryForBranch(actor, branch)) {
      return res.status(403).json({
        error: isSecondaryBranch(branch)
          ? 'إدارة حالة الحسابات تتطلب صلاحية إدارة الأفراد والصلاحيات'
          : 'إدارة حالة الحسابات تتطلب امتلاك كامل الصلاحيات الإدارية',
      });
    }
    const body = req.body || {};
    if (typeof body.isActive !== 'boolean') {
      return res.status(400).json({ error: 'يرجى تحديد الحالة المطلوبة (تفعيل أو إيقاف)' });
    }
    const nextActive = body.isActive;
    const requestedIds = Array.isArray(body.userIds)
      ? new Set(body.userIds.map((v) => Number(v)).filter((n) => Number.isInteger(n) && n > 0))
      : null;

    const actorIsSupreme = isSupremePresident(actor);
    const allUsers = await listAllUsersForGroups(branch);
    const eligibleIds = allUsers
      .filter((u) => {
        if (requestedIds && !requestedIds.has(u.id)) return false;
        if (u.id === actor.id) return false;
        if (isSupremePresident(u)) return false;
        if (u.role === 'president' && !actorIsSupreme) return false;
        return Boolean(u.isActive) !== nextActive;
      })
      .map((u) => u.id);

    let updatedIds = [];
    if (eligibleIds.length > 0) {
      if (!isNeon) {
        const db = readLocal();
        const usersKey = getLocalUsersKey(branch);
        const idSet = new Set(eligibleIds);
        for (const u of db[usersKey] || []) {
          if (idSet.has(u.id) && Boolean(u.isActive) !== nextActive) {
            u.isActive = nextActive;
            updatedIds.push(u.id);
          }
        }
        if (updatedIds.length > 0) writeLocal(db);
      } else {
        const tableName = getPgUsersTable(branch);
        const r = await getPool().query(
          `UPDATE ${tableName} SET is_active = $1 WHERE id = ANY($2::int[]) AND is_active IS DISTINCT FROM $1 RETURNING id`,
          [nextActive, eligibleIds]
        );
        updatedIds = (r.rows || []).map((row) => Number(row.id)).filter((n) => Number.isInteger(n) && n > 0);
        for (const uid of updatedIds) {
          invalidateUserCache(uid, branch);
        }
      }
    }

    if (updatedIds.length > 0) {
      await recordAuditLog(
        actor,
        {
          category: 'users',
          action: nextActive ? 'user.bulk_activate' : 'user.bulk_deactivate',
          actionLabel: nextActive ? 'تفعيل جماعي للحسابات' : 'إيقاف جماعي للحسابات',
          targetType: 'users',
          targetId: null,
          targetName: `${updatedIds.length} حساب`,
          details: nextActive
            ? `تم تفعيل ${updatedIds.length} حساب دفعة واحدة`
            : `تم إيقاف ${updatedIds.length} حساب مؤقتاً دفعة واحدة (مع بقاء حسابك وحساب الرئيس المؤسس نشطين)`,
        },
        branch
      );
    }
    res.json({ ok: true, updatedCount: updatedIds.length, updatedIds });
  } catch (err) {
    console.error('Bulk user active error:', err);
    res.status(500).json({ error: 'تعذر تحديث حالة الحسابات دفعة واحدة' });
  }
});

app.delete('/api/users/:id', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    const actorIsSupreme = isSupremePresident(actor);
    if (!canAccessDirectoryForBranch(actor, branch) || (!actorIsSupreme && actor.role !== 'president')) {
      return res.status(403).json({ error: 'الحذف مخصص لرئيس النشاط المكتمل الصلاحيات فقط' });
    }
    const id = Number(req.params.id);
    if (id === actor.id) return res.status(400).json({ error: 'لا يمكن حذف الحساب المسجل حالياً' });
    const target = await findUserById(id, branch);
    if (!target) return res.status(404).json({ error: 'الحساب غير موجود' });
    if (isSupremePresident(target)) {
      return res.status(403).json({ error: 'حساب الرئيس عبدالرحمن نسيم محمي ولا يمكن حذفه' });
    }
    if (target.role === 'president' && !actorIsSupreme) {
      return res.status(403).json({ error: 'حذف رئيس نشاط آخر مخصص للرئيس عبدالرحمن نسيم فقط' });
    }
    if (!isNeon) {
      const db = readLocal();
      const usersKey = getLocalUsersKey(branch);
      db[usersKey] = (db[usersKey] || []).filter((u) => u.id !== id);
      writeLocal(db);
    } else {
      const tableName = getPgUsersTable(branch);
      await getPool().query(`DELETE FROM ${tableName} WHERE id=$1`, [id]);
      invalidateUserCache(id, branch);
    }
    await recordAuditLog(
      actor,
      {
        category: 'users',
        action: 'user.delete',
        actionLabel: 'حذف حساب مستخدم',
        targetType: 'user',
        targetId: target.id,
        targetName: target.fullName,
        details:
          isSecondaryBranch(branch)
            ? `الرمز: ${target.memberCode} · الرتبة: ${target.role}`
            : `الرمز: ${target.memberCode} · الرتبة: ${target.role} · النقاط: ${target.points}`,
      },
      branch
    );
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف الحساب' });
  }
});

const getLocalSubmissionsKey = (branch = 'activity') =>
  normalizeSystemBranch(branch) === 'clinic' ? 'clinicSubmissions' : 'submissions';
const getPgSubmissionsTable = (branch = 'activity') =>
  normalizeSystemBranch(branch) === 'clinic' ? 'clinic_submissions' : 'submissions';
const getLocalComplaintsKey = (branch = 'activity') =>
  normalizeSystemBranch(branch) === 'clinic' ? 'clinicComplaints' : 'complaints';
const getPgComplaintsTable = (branch = 'activity') =>
  normalizeSystemBranch(branch) === 'clinic' ? 'clinic_complaints' : 'complaints';

app.get('/api/submissions', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const isClinic = branch === 'clinic';
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe(branch);
    const canReviewSubs = isClinic
      ? canReviewAchievements(u)
      : canReviewAchievements(u) ||
        hasPerm(u, 'manage_reports') ||
        hasPerm(u, 'view_monitoring');
    if (!isClinic && !canReviewSubs && (isExemptUnit(u) || isBroadcastRestrictedMember(u, sysSettings))) {
      return res.json({ submissions: [] });
    }
    if (!isNeon) {
      const db = readLocal();
      const subs = db[getLocalSubmissionsKey(branch)] || [];
      if (isClinic) {
        return res.json({ submissions: canReviewSubs ? subs : subs.filter((s) => s.studentId === u.id) });
      }
      const restrictedIds = new Set(
        (db.users || [])
          .filter((x) => isExemptUnit(x) || isBroadcastRestrictedMember(x, sysSettings))
          .map((x) => x.id)
      );
      const list = canReviewSubs
        ? subs.filter((s) => !restrictedIds.has(s.studentId))
        : subs.filter((s) => s.studentId === u.id);
      return res.json({ submissions: list });
    }
    const p = getPool();
    const subTable = getPgSubmissionsTable(branch);
    if (!canReviewSubs) {
      const r = await p.query(`SELECT * FROM ${subTable} WHERE student_id=$1 ORDER BY id DESC`, [u.id]);
      return res.json({ submissions: r.rows.map(mapSubmission) });
    }
    if (isClinic) {
      const r = await p.query(`SELECT * FROM ${subTable} ORDER BY id DESC`);
      return res.json({ submissions: r.rows.map(mapSubmission) });
    }
    const [r, uRes] = await Promise.all([
      p.query(`SELECT * FROM ${subTable} ORDER BY id DESC`),
      p.query('SELECT id, role, unit FROM users'),
    ]);
    const restrictedIds = new Set(
      uRes.rows
        .filter((x) => isExemptUnit(x) || isBroadcastRestrictedMember(x, sysSettings))
        .map((x) => Number(x.id))
    );
    res.json({ submissions: r.rows.map(mapSubmission).filter((s) => !restrictedIds.has(s.studentId)) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب تقديمات الإنجازات' });
  }
});

app.post('/api/submissions', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const isClinic = branch === 'clinic';
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe(branch);
    if (isClinic && isMgmt(u.role, sysSettings)) {
      return res.status(403).json({ error: 'تقديم الإنجازات متاح للأفراد والطلاب فقط وليس للإدارة' });
    }
    if (!isClinic && isExemptUnit(u)) {
      return res.status(403).json({ error: 'حسابات قسم المستثنى غير مصرح لها بتقديم الإنجازات' });
    }
    if (!isClinic && isBroadcastRestrictedMember(u, sysSettings)) {
      return res.status(403).json({ error: 'حسابات لجنة أو رتبة الإذاعة المدرسية غير مصرح لها بتقديم الإنجازات' });
    }
    const { title, details, unit, activityDate: rawActivityDate } = req.body || {};
    if (!String(title || '').trim()) return res.status(400).json({ error: 'يرجى كتابة عنوان الإنجاز' });
    const activityDate = String(rawActivityDate || '').trim() || new Date().toISOString().slice(0, 10);
    const subUnit = unit || u.unit || (isClinic ? 'general' : 'activity_1');

    if (!isNeon) {
      const db = readLocal();
      const key = getLocalSubmissionsKey(branch);
      db.counters[key] = (db.counters[key] || 0) + 1;
      db[key] = Array.isArray(db[key]) ? db[key] : [];
      const item = {
        id: db.counters[key], studentId: u.id, studentName: u.fullName, studentCode: u.memberCode,
        unit: subUnit, title: title.trim(), details: String(details || '').trim(), activityDate,
        status: 'pending', awardedPoints: 0, adminNote: '', reviewedByName: null,
        createdAt: new Date().toISOString(),
      };
      db[key].unshift(item);
      writeLocal(db);
      if (isClinic) {
        await recordAuditLog(u, {
          category: 'submissions',
          action: 'submission.create',
          actionLabel: 'تقديم إنجاز في العيادة الصحية',
          targetType: 'submission',
          targetId: item.id,
          targetName: item.title,
          details: item.details ? item.details.slice(0, 120) : `تاريخ التنفيذ: ${activityDate}`,
        }, branch);
      }
      return res.status(201).json({ submission: item });
    }
    const subTable = getPgSubmissionsTable(branch);
    const r = await getPool().query(
      `INSERT INTO ${subTable} (student_id, student_name, student_code, unit, title, details, activity_date)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
      [u.id, u.fullName, u.memberCode, subUnit, title.trim(), String(details || '').trim(), activityDate]
    );
    const created = mapSubmission(r.rows[0]);
    if (isClinic) {
      await recordAuditLog(u, {
        category: 'submissions',
        action: 'submission.create',
        actionLabel: 'تقديم إنجاز في العيادة الصحية',
        targetType: 'submission',
        targetId: created.id,
        targetName: created.title,
        details: created.details ? created.details.slice(0, 120) : `تاريخ التنفيذ: ${activityDate}`,
      }, branch);
    }
    res.status(201).json({ submission: created });
  } catch {
    res.status(500).json({ error: 'تعذر إرسال الإنجاز' });
  }
});

app.patch('/api/submissions/:id', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const isClinic = branch === 'clinic';
    if (!canReviewAchievements(req.user)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية اعتماد الإنجازات' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const { decision, awardedPoints, adminNote } = req.body || {};
    if (decision !== 'approved' && decision !== 'rejected') {
      return res.status(400).json({ error: 'يرجى اختيار قبول أو رفض' });
    }
    const pts = isClinic ? 0 : (decision === 'approved' ? Math.max(0, Number(awardedPoints || 0)) : 0);
    const note = String(adminNote || '').trim();

    if (!isNeon) {
      const db = readLocal();
      const key = getLocalSubmissionsKey(branch);
      const list = Array.isArray(db[key]) ? db[key] : [];
      const sub = list.find((s) => s.id === id);
      if (!sub) return res.status(404).json({ error: 'التقديم غير موجود' });
      const prevPts = sub.status === 'approved' ? Number(sub.awardedPoints || 0) : 0;
      const diff = pts - prevPts;
      sub.status = decision;
      sub.awardedPoints = pts;
      sub.adminNote = note;
      sub.reviewedByName = req.user.fullName;
      if (!isClinic) {
        const st = db.users.find((u) => u.id === sub.studentId);
        if (st) st.points = Math.max(0, Number(st.points || 0) + diff);
      }
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'submissions',
        action: 'submission.review',
        actionLabel: decision === 'approved'
          ? (isClinic ? 'اعتماد إنجاز في العيادة الصحية' : 'اعتماد إنجاز طالب')
          : (isClinic ? 'رفض إنجاز في العيادة الصحية' : 'رفض إنجاز طالب'),
        targetType: 'submission',
        targetId: sub.id,
        targetName: `${sub.studentName} — ${sub.title}`,
        details: `${decision === 'approved' ? (isClinic ? 'معتمد' : `النقاط الممنوحة: +${pts}`) : 'مرفوض'}${note ? ` · ${note}` : ''}`,
      }, branch);
      return res.json({ submission: sub });
    }

    const p = getPool();
    const subTable = getPgSubmissionsTable(branch);
    const prevR = await p.query(`SELECT * FROM ${subTable} WHERE id=$1`, [id]);
    if (prevR.rowCount === 0) return res.status(404).json({ error: 'التقديم غير موجود' });
    const prev = prevR.rows[0];
    const diff = pts - (prev.status === 'approved' ? Number(prev.awarded_points || 0) : 0);
    const r = await p.query(
      `UPDATE ${subTable} SET status=$1, awarded_points=$2, admin_note=$3, reviewed_by_name=$4 WHERE id=$5 RETURNING *`,
      [decision, pts, note, req.user.fullName, id]
    );
    if (!isClinic && diff !== 0) {
      await p.query('UPDATE users SET points = GREATEST(0, points + $1) WHERE id=$2', [diff, prev.student_id]);
      invalidateUserCache(prev.student_id, 'activity');
    }
    const reviewed = mapSubmission(r.rows[0]);
    await recordAuditLog(req.user, {
      category: 'submissions',
      action: 'submission.review',
      actionLabel: decision === 'approved'
        ? (isClinic ? 'اعتماد إنجاز في العيادة الصحية' : 'اعتماد إنجاز طالب')
        : (isClinic ? 'رفض إنجاز في العيادة الصحية' : 'رفض إنجاز طالب'),
      targetType: 'submission',
      targetId: reviewed.id,
      targetName: `${reviewed.studentName} — ${reviewed.title}`,
      details: `${decision === 'approved' ? (isClinic ? 'معتمد' : `النقاط الممنوحة: +${pts}`) : 'مرفوض'}${note ? ` · ${note}` : ''}`,
    }, branch);
    res.json({ submission: reviewed });
  } catch {
    res.status(500).json({ error: 'تعذر مراجعة الإنجاز' });
  }
});

app.get('/api/complaints', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const isClinic = branch === 'clinic';
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe(branch);
    const canReview = canReviewComplaints(u);
    if (!isClinic && !canReview && (isExemptUnit(u) || isBroadcastRestrictedMember(u, sysSettings))) {
      return res.json({ complaints: [] });
    }
    if (!isNeon) {
      const db = readLocal();
      const all = db[getLocalComplaintsKey(branch)] || [];
      const list = canReview ? all : all.filter((c) => c.reporterId === u.id);
      return res.json({ complaints: list });
    }
    const table = getPgComplaintsTable(branch);
    const r = canReview
      ? await getPool().query(`SELECT * FROM ${table} ORDER BY id DESC`)
      : await getPool().query(`SELECT * FROM ${table} WHERE reporter_id=$1 ORDER BY id DESC`, [u.id]);
    res.json({ complaints: r.rows.map(mapComplaint) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب الشكاوى' });
  }
});

app.post('/api/complaints', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const isClinic = branch === 'clinic';
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe(branch);
    if (isClinic && isMgmt(u.role, sysSettings)) {
      return res.status(403).json({ error: 'تقديم الشكاوي متاح للأفراد والطلاب فقط وليس للإدارة' });
    }
    if (!isClinic && isExemptUnit(u)) {
      return res.status(403).json({ error: 'حسابات قسم المستثنى غير مصرح لها بتقديم الشكاوى' });
    }
    if (!isClinic && isBroadcastRestrictedMember(u, sysSettings)) {
      return res.status(403).json({ error: 'حسابات لجنة أو رتبة الإذاعة المدرسية غير مصرح لها بتقديم الشكاوى' });
    }
    const { targetStudentName, reason, details } = req.body || {};
    if (!String(targetStudentName || '').trim() || !String(reason || '').trim()) {
      return res.status(400).json({ error: 'يرجى كتابة الطرف المعني والسبب' });
    }
    if (!isNeon) {
      const db = readLocal();
      const key = getLocalComplaintsKey(branch);
      db.counters[key] = (db.counters[key] || 0) + 1;
      db[key] = Array.isArray(db[key]) ? db[key] : [];
      const item = {
        id: db.counters[key], reporterId: u.id, reporterName: u.fullName,
        targetStudentName: targetStudentName.trim(), reason: reason.trim(),
        details: String(details || '').trim(), status: 'new', adminResponse: '',
        createdAt: new Date().toISOString(),
      };
      db[key].unshift(item);
      writeLocal(db);
      if (isClinic) {
        await recordAuditLog(u, {
          category: 'submissions',
          action: 'complaint.create',
          actionLabel: 'رفع شكوى في العيادة الصحية',
          targetType: 'complaint',
          targetId: item.id,
          targetName: item.targetStudentName,
          details: item.reason,
        }, branch);
      }
      return res.status(201).json({ complaint: item });
    }
    const table = getPgComplaintsTable(branch);
    const r = await getPool().query(
      `INSERT INTO ${table} (reporter_id, reporter_name, target_student_name, reason, details)
       VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [u.id, u.fullName, targetStudentName.trim(), reason.trim(), String(details || '').trim()]
    );
    const created = mapComplaint(r.rows[0]);
    if (isClinic) {
      await recordAuditLog(u, {
        category: 'submissions',
        action: 'complaint.create',
        actionLabel: 'رفع شكوى في العيادة الصحية',
        targetType: 'complaint',
        targetId: created.id,
        targetName: created.targetStudentName,
        details: created.reason,
      }, branch);
    }
    res.status(201).json({ complaint: created });
  } catch {
    res.status(500).json({ error: 'تعذر إرسال الشكوى' });
  }
});

app.patch('/api/complaints/:id', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const isClinic = branch === 'clinic';
    if (!canReviewComplaints(req.user)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية مراجعة الشكاوى' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const { status, adminResponse } = req.body || {};
    const nextStatus = status || 'resolved';
    const cleanResponse = String(adminResponse || '').trim();
    if (!isNeon) {
      const db = readLocal();
      const list = Array.isArray(db[getLocalComplaintsKey(branch)]) ? db[getLocalComplaintsKey(branch)] : [];
      const item = list.find((c) => c.id === id);
      if (!item) return res.status(404).json({ error: 'الشكوى غير موجودة' });
      item.status = nextStatus;
      item.adminResponse = cleanResponse;
      writeLocal(db);
      if (isClinic) {
        await recordAuditLog(req.user, {
          category: 'submissions',
          action: 'complaint.update',
          actionLabel: 'تحديث حالة شكوى في العيادة الصحية',
          targetType: 'complaint',
          targetId: item.id,
          targetName: item.targetStudentName,
          details: `الحالة: ${nextStatus}${cleanResponse ? ` · ${cleanResponse}` : ''}`,
        }, branch);
      }
      return res.json({ complaint: item });
    }
    const table = getPgComplaintsTable(branch);
    const r = await getPool().query(
      `UPDATE ${table} SET status=$1, admin_response=$2 WHERE id=$3 RETURNING *`,
      [nextStatus, cleanResponse, id]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'الشكوى غير موجودة' });
    const updated = mapComplaint(r.rows[0]);
    if (isClinic) {
      await recordAuditLog(req.user, {
        category: 'submissions',
        action: 'complaint.update',
        actionLabel: 'تحديث حالة شكوى في العيادة الصحية',
        targetType: 'complaint',
        targetId: updated.id,
        targetName: updated.targetStudentName,
        details: `الحالة: ${nextStatus}${cleanResponse ? ` · ${cleanResponse}` : ''}`,
      }, branch);
    }
    res.json({ complaint: updated });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث الشكوى' });
  }
});

app.get('/api/suggestions', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe();
    const canReview = hasPerm(u, 'review_submissions');
    if (!canReview && (isExemptUnit(u) || isBroadcastRestrictedMember(u, sysSettings))) {
      return res.json({ suggestions: [] });
    }
    if (!isNeon) {
      const db = readLocal();
      const list = canReview ? db.suggestions : db.suggestions.filter((s) => s.studentId === u.id);
      return res.json({ suggestions: list });
    }
    const r = canReview
      ? await getPool().query('SELECT * FROM suggestions ORDER BY id DESC')
      : await getPool().query('SELECT * FROM suggestions WHERE student_id=$1 ORDER BY id DESC', [u.id]);
    res.json({ suggestions: r.rows.map(mapSuggestion) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب الاقتراحات' });
  }
});

const WEEKLY_SUBMISSION_DAYS = 7;

const toRiyadhDateYmd = (input = new Date()) => {
  const d = typeof input === 'string' ? new Date(input) : input;
  if (Number.isNaN(d.getTime())) return getRiyadhTodayDate();
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Riyadh' }).format(d);
};

const addDaysToYmd = (ymd, days) => {
  const ms = Date.parse(`${ymd}T00:00:00Z`);
  if (!Number.isFinite(ms)) return ymd;
  return new Date(ms + days * 86_400_000).toISOString().slice(0, 10);
};

const formatArabicDays = (days) => {
  if (days <= 1) return 'يوم واحد';
  if (days === 2) return 'يومين';
  if (days <= 10) return `${days} أيام`;
  return `${days} يوماً`;
};

const evaluateWeeklySubmissionLimit = (items) => {
  const valid = (items || [])
    .filter((item) => Boolean(item && item.createdAt))
    .sort((a, b) => Date.parse(String(b.createdAt)) - Date.parse(String(a.createdAt)));
  const latest = valid[0];
  if (!latest || !latest.createdAt) {
    return { canSubmit: true, daysRemaining: 0, lastDate: null, nextAvailableDate: null };
  }
  const today = getRiyadhTodayDate();
  const lastDate = toRiyadhDateYmd(latest.createdAt);
  const msDiff = Date.parse(`${today}T00:00:00Z`) - Date.parse(`${lastDate}T00:00:00Z`);
  const daysElapsed = Number.isFinite(msDiff) ? Math.floor(msDiff / 86_400_000) : WEEKLY_SUBMISSION_DAYS;
  if (daysElapsed < WEEKLY_SUBMISSION_DAYS) {
    const daysRemaining = Math.max(1, WEEKLY_SUBMISSION_DAYS - Math.max(0, daysElapsed));
    return {
      canSubmit: false,
      daysRemaining,
      lastDate,
      nextAvailableDate: addDaysToYmd(lastDate, WEEKLY_SUBMISSION_DAYS),
    };
  }
  return { canSubmit: true, daysRemaining: 0, lastDate, nextAvailableDate: null };
};

app.post('/api/suggestions', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe();
    if (isExemptUnit(u)) {
      return res.status(403).json({ error: 'حسابات قسم المستثنى غير مصرح لها بتقديم الاقتراحات' });
    }
    if (isBroadcastRestrictedMember(u, sysSettings)) {
      return res.status(403).json({ error: 'حسابات لجنة أو رتبة الإذاعة المدرسية غير مصرح لها بتقديم الاقتراحات' });
    }
    const { title, details } = req.body || {};
    if (!String(title || '').trim()) return res.status(400).json({ error: 'يرجى كتابة الاقتراح' });
    if (!isNeon) {
      const db = readLocal();
      const weekly = evaluateWeeklySubmissionLimit(db.suggestions.filter((s) => s.studentId === u.id));
      if (!weekly.canSubmit) {
        return res.status(429).json({
          error: `يحق لك تقديم اقتراح واحد فقط كل أسبوع — متبقٍّ ${formatArabicDays(weekly.daysRemaining)} على إتاحة التقديم التالي (${weekly.nextAvailableDate}).`,
        });
      }
      db.counters.suggestions += 1;
      const item = {
        id: db.counters.suggestions, studentId: u.id, studentName: u.fullName,
        title: title.trim(), details: String(details || '').trim(), status: 'new', adminResponse: '',
        createdAt: new Date().toISOString(),
      };
      db.suggestions.unshift(item);
      writeLocal(db);
      return res.status(201).json({ suggestion: item });
    }
    const existing = await getPool().query('SELECT created_at FROM suggestions WHERE student_id=$1 ORDER BY id DESC LIMIT 5', [u.id]);
    const weekly = evaluateWeeklySubmissionLimit(existing.rows.map((row) => ({ createdAt: new Date(row.created_at).toISOString() })));
    if (!weekly.canSubmit) {
      return res.status(429).json({
        error: `يحق لك تقديم اقتراح واحد فقط كل أسبوع — متبقٍّ ${formatArabicDays(weekly.daysRemaining)} على إتاحة التقديم التالي (${weekly.nextAvailableDate}).`,
      });
    }
    const r = await getPool().query(
      'INSERT INTO suggestions (student_id, student_name, title, details) VALUES ($1,$2,$3,$4) RETURNING *',
      [u.id, u.fullName, title.trim(), String(details || '').trim()]
    );
    res.status(201).json({ suggestion: mapSuggestion(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر إرسال الاقتراح' });
  }
});

app.patch('/api/suggestions/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'review_submissions')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية مراجعة الاقتراحات' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const { status, adminResponse } = req.body || {};
    if (!isNeon) {
      const db = readLocal();
      const item = db.suggestions.find((s) => s.id === id);
      if (!item) return res.status(404).json({ error: 'الاقتراح غير موجود' });
      item.status = status || 'reviewed';
      item.adminResponse = String(adminResponse || '').trim();
      writeLocal(db);
      return res.json({ suggestion: item });
    }
    const r = await getPool().query(
      'UPDATE suggestions SET status=$1, admin_response=$2 WHERE id=$3 RETURNING *',
      [status || 'reviewed', String(adminResponse || '').trim(), id]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'الاقتراح غير موجود' });
    res.json({ suggestion: mapSuggestion(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث الاقتراح' });
  }
});

// ==================== INITIATIVES (تقديم فكرة مبادرة) ====================

app.get('/api/initiatives', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe();
    const canReview =
      hasPerm(u, 'review_submissions') ||
      hasPerm(u, 'manage_reports') ||
      hasPerm(u, 'view_monitoring');
    if (!canReview && (isExemptUnit(u) || isBroadcastRestrictedMember(u, sysSettings))) {
      return res.json({ initiatives: [] });
    }
    if (!isNeon) {
      const db = readLocal();
      const list = canReview ? (db.initiatives || []) : (db.initiatives || []).filter((i) => i.studentId === u.id);
      return res.json({ initiatives: list });
    }
    const r = canReview
      ? await getPool().query('SELECT * FROM initiatives ORDER BY id DESC')
      : await getPool().query('SELECT * FROM initiatives WHERE student_id=$1 ORDER BY id DESC', [u.id]);
    res.json({ initiatives: r.rows.map(mapInitiative) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب أفكار المبادرات' });
  }
});

app.post('/api/initiatives', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe();
    if (isExemptUnit(u)) {
      return res.status(403).json({ error: 'حسابات قسم المستثنى غير مصرح لها بتقديم أفكار المبادرات' });
    }
    if (isBroadcastRestrictedMember(u, sysSettings)) {
      return res.status(403).json({ error: 'حسابات لجنة أو رتبة الإذاعة المدرسية غير مصرح لها بتقديم أفكار المبادرات' });
    }
    const { title, category, targetUnit, resources, expectedImpact, details } = req.body || {};
    if (!String(title || '').trim()) {
      return res.status(400).json({ error: 'يرجى كتابة عنوان فكرة المبادرة' });
    }
    const allowedUnits = sysSettings.unitDefinitions
      .map((item) => item.key)
      .filter((k) => k !== 'exempt' && k !== 'command');
    const safeTargetUnit = allowedUnits.includes(targetUnit) ? targetUnit : (allowedUnits[0] || 'general');
    const cleanCategory = String(category || 'تطوعية').trim() || 'تطوعية';

    if (!isNeon) {
      const db = readLocal();
      db.initiatives = Array.isArray(db.initiatives) ? db.initiatives : [];
      const weekly = evaluateWeeklySubmissionLimit(db.initiatives.filter((i) => i.studentId === u.id));
      if (!weekly.canSubmit) {
        return res.status(429).json({
          error: `يحق لك تقديم فكرة مبادرة واحدة فقط كل أسبوع — متبقٍّ ${formatArabicDays(weekly.daysRemaining)} على إتاحة التقديم التالي (${weekly.nextAvailableDate}).`,
        });
      }
      db.counters.initiatives = (db.counters.initiatives || 0) + 1;
      const item = {
        id: db.counters.initiatives,
        studentId: u.id,
        studentName: u.fullName,
        studentCode: u.memberCode,
        unit: u.unit,
        title: String(title).trim(),
        category: cleanCategory,
        targetUnit: safeTargetUnit,
        resources: String(resources || '').trim(),
        expectedImpact: String(expectedImpact || '').trim(),
        details: String(details || '').trim(),
        status: 'pending',
        awardedPoints: 0,
        adminNote: '',
        reviewedByName: null,
        createdAt: new Date().toISOString(),
      };
      db.initiatives.unshift(item);
      writeLocal(db);
      return res.status(201).json({ initiative: item });
    }

    const existingIni = await getPool().query('SELECT created_at FROM initiatives WHERE student_id=$1 ORDER BY id DESC LIMIT 5', [u.id]);
    const weekly = evaluateWeeklySubmissionLimit(existingIni.rows.map((row) => ({ createdAt: new Date(row.created_at).toISOString() })));
    if (!weekly.canSubmit) {
      return res.status(429).json({
        error: `يحق لك تقديم فكرة مبادرة واحدة فقط كل أسبوع — متبقٍّ ${formatArabicDays(weekly.daysRemaining)} على إتاحة التقديم التالي (${weekly.nextAvailableDate}).`,
      });
    }

    const r = await getPool().query(
      `INSERT INTO initiatives (student_id, student_name, student_code, unit, title, category, target_unit, resources, expected_impact, details, status, awarded_points, admin_note, reviewed_by_name)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending',0,'',NULL) RETURNING *`,
      [
        u.id,
        u.fullName,
        u.memberCode,
        u.unit,
        String(title).trim(),
        cleanCategory,
        safeTargetUnit,
        String(resources || '').trim(),
        String(expectedImpact || '').trim(),
        String(details || '').trim(),
      ]
    );
    res.status(201).json({ initiative: mapInitiative(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر إرسال فكرة المبادرة' });
  }
});

app.patch('/api/initiatives/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'review_submissions')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية مراجعة أفكار المبادرات' });
    }
    await ensureReady();
    const actor = req.user;
    const id = Number(req.params.id);
    const { status, awardedPoints, adminNote } = req.body || {};
    const allowedStatuses = ['pending', 'approved', 'in_progress', 'completed', 'rejected'];
    if (!status || !allowedStatuses.includes(status)) {
      return res.status(400).json({ error: 'حالة المبادرة غير صالحة' });
    }
    const shouldAward = status === 'approved' || status === 'in_progress' || status === 'completed';
    const requestedPoints =
      awardedPoints !== undefined && Number.isFinite(Number(awardedPoints))
        ? Math.max(0, Math.min(100, Math.round(Number(awardedPoints))))
        : 0;
    const cleanNote = String(adminNote || '').trim();

    if (!isNeon) {
      const db = readLocal();
      db.initiatives = Array.isArray(db.initiatives) ? db.initiatives : [];
      const item = db.initiatives.find((i) => i.id === id);
      if (!item) return res.status(404).json({ error: 'فكرة المبادرة غير موجودة' });
      let nextPoints = item.awardedPoints || 0;
      if (item.status === 'pending' && shouldAward && nextPoints === 0 && requestedPoints > 0) {
        nextPoints = requestedPoints;
        const targetUser = db.users.find((usr) => usr.id === item.studentId);
        if (targetUser) targetUser.points += requestedPoints;
      } else if (status === 'rejected' && item.status === 'pending') {
        nextPoints = 0;
      }
      item.status = status;
      item.awardedPoints = nextPoints;
      item.adminNote = cleanNote;
      item.reviewedByName = actor.fullName;
      writeLocal(db);
      await recordAuditLog(actor, {
        category: 'submissions',
        action: 'initiative.review',
        actionLabel: 'مراجعة فكرة مبادرة',
        targetType: 'initiative',
        targetId: item.id,
        targetName: `${item.studentName} — ${item.title}`,
        details: `الحالة: ${item.status}${item.awardedPoints > 0 ? ` · النقاط: +${item.awardedPoints}` : ''}${cleanNote ? ` · ${cleanNote}` : ''}`,
      });
      return res.json({ initiative: item });
    }

    const existing = await getPool().query('SELECT * FROM initiatives WHERE id=$1', [id]);
    if (existing.rowCount === 0) return res.status(404).json({ error: 'فكرة المبادرة غير موجودة' });
    const prev = mapInitiative(existing.rows[0]);
    let nextPoints = prev.awardedPoints;
    if (prev.status === 'pending' && shouldAward && prev.awardedPoints === 0 && requestedPoints > 0) {
      nextPoints = requestedPoints;
    } else if (status === 'rejected' && prev.status === 'pending') {
      nextPoints = 0;
    }

    const r = await getPool().query(
      'UPDATE initiatives SET status=$1, awarded_points=$2, admin_note=$3, reviewed_by_name=$4 WHERE id=$5 RETURNING *',
      [status, nextPoints, cleanNote, actor.fullName, id]
    );
    if (prev.status === 'pending' && shouldAward && prev.awardedPoints === 0 && requestedPoints > 0) {
      await getPool().query('UPDATE users SET points = points + $1 WHERE id = $2', [requestedPoints, prev.studentId]);
      invalidateUserCache(prev.studentId, 'activity');
    }
    const updatedInit = mapInitiative(r.rows[0]);
    await recordAuditLog(actor, {
      category: 'submissions',
      action: 'initiative.review',
      actionLabel: 'مراجعة فكرة مبادرة',
      targetType: 'initiative',
      targetId: updatedInit.id,
      targetName: `${updatedInit.studentName} — ${updatedInit.title}`,
      details: `الحالة: ${updatedInit.status}${updatedInit.awardedPoints > 0 ? ` · النقاط: +${updatedInit.awardedPoints}` : ''}${cleanNote ? ` · ${cleanNote}` : ''}`,
    });
    res.json({ initiative: updatedInit });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث فكرة المبادرة' });
  }
});

app.delete('/api/initiatives/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    const id = Number(req.params.id);
    const isAdmin = hasPerm(actor, 'review_submissions');

    if (!isNeon) {
      const db = readLocal();
      db.initiatives = Array.isArray(db.initiatives) ? db.initiatives : [];
      const target = db.initiatives.find((i) => i.id === id);
      if (!target) return res.status(404).json({ error: 'فكرة المبادرة غير موجودة' });
      const isPendingOwner = target.studentId === actor.id && target.status === 'pending';
      if (!isAdmin && !isPendingOwner) {
        return res.status(403).json({ error: 'ليس لديك صلاحية حذف فكرة المبادرة' });
      }
      db.initiatives = db.initiatives.filter((i) => i.id !== id);
      writeLocal(db);
      if (isAdmin && target.studentId !== actor.id) {
        await recordAuditLog(actor, {
          category: 'submissions',
          action: 'initiative.delete',
          actionLabel: 'حذف فكرة مبادرة',
          targetType: 'initiative',
          targetId: target.id,
          targetName: `${target.studentName} — ${target.title}`,
          details: `الحالة وقت الحذف: ${target.status}`,
        });
      }
      return res.json({ ok: true });
    }

    const existing = await getPool().query('SELECT * FROM initiatives WHERE id=$1 LIMIT 1', [id]);
    if (existing.rowCount === 0) return res.status(404).json({ error: 'فكرة المبادرة غير موجودة' });
    const target = mapInitiative(existing.rows[0]);
    const isPendingOwner = target.studentId === actor.id && target.status === 'pending';
    if (!isAdmin && !isPendingOwner) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف فكرة المبادرة' });
    }
    await getPool().query('DELETE FROM initiatives WHERE id=$1', [id]);
    if (isAdmin && target.studentId !== actor.id) {
      await recordAuditLog(actor, {
        category: 'submissions',
        action: 'initiative.delete',
        actionLabel: 'حذف فكرة مبادرة',
        targetType: 'initiative',
        targetId: target.id,
        targetName: `${target.studentName} — ${target.title}`,
        details: `الحالة وقت الحذف: ${target.status}`,
      });
    }
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف فكرة المبادرة' });
  }
});

// ==================== سجل التدقيق الإداري (Audit Log) ====================

function mapAuditLogRow(r) {
  return {
    id: Number(r.id),
    actorId: Number(r.actor_id),
    actorName: String(r.actor_name || ''),
    actorRole: r.actor_role || 'president',
    category: r.category || 'users',
    action: String(r.action || ''),
    actionLabel: String(r.action_label || ''),
    targetType: String(r.target_type || ''),
    targetId: r.target_id !== null && r.target_id !== undefined ? Number(r.target_id) : null,
    targetName: String(r.target_name || ''),
    details: String(r.details || ''),
    createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
  };
}

const getLocalAuditKey = (branch) =>
  branch === 'clinic' ? 'clinicAuditLogs' : branch === 'system' ? 'systemAuditLogs' : 'auditLogs';
const getPgAuditTable = (branch) =>
  branch === 'clinic' ? 'clinic_audit_logs' : branch === 'system' ? 'system_audit_logs' : 'audit_logs';

async function recordAuditLog(actor, entry, branch = 'activity') {
  if (!actor) return;
  const normBranch = normalizeSystemBranch(branch);
  try {
    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      const key = getLocalAuditKey(normBranch);
      db.counters = db.counters || {};
      db.counters[key] = (db.counters[key] || 0) + 1;
      db[key] = Array.isArray(db[key]) ? db[key] : [];
      const item = {
        id: db.counters[key],
        actorId: actor.id,
        actorName: actor.fullName,
        actorRole: actor.role,
        category: entry.category,
        action: entry.action,
        actionLabel: entry.actionLabel,
        targetType: entry.targetType || '',
        targetId: entry.targetId ?? null,
        targetName: entry.targetName || '',
        details: entry.details || '',
        createdAt: new Date().toISOString(),
      };
      db[key].unshift(item);
      if (db[key].length > 2000) {
        db[key] = db[key].slice(0, 2000);
      }
      writeLocal(db);
      return;
    }
    const table = getPgAuditTable(normBranch);
    await getPool().query(
      `INSERT INTO ${table} (actor_id, actor_name, actor_role, category, action, action_label, target_type, target_id, target_name, details)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [
        actor.id,
        actor.fullName,
        actor.role,
        entry.category,
        entry.action,
        entry.actionLabel,
        entry.targetType || '',
        entry.targetId ?? null,
        entry.targetName || '',
        entry.details || '',
      ]
    );
  } catch (err) {
    console.error('Audit log insert failed:', err);
  }
}

app.get('/api/audit-logs', requireAuth, async (req, res) => {
  try {
    const branch = normalizeSystemBranch(req.authBranch);
    if (!canViewAuditLogs(req.user)) {
      return res.status(403).json({ error: 'الاطلاع على سجل التدقيق الإداري مخصص للرئيس ومن يملك الصلاحية فقط' });
    }
    await ensureReady();
    const limitParam = Number(req.query.limit || 300);
    const safeLimit = Math.max(1, Math.min(1000, Number.isFinite(limitParam) && limitParam > 0 ? limitParam : 300));
    const categoryFilter = String(req.query.category || '').trim();
    const actorFilter = Number(req.query.actorId || 0);
    const searchFilter = String(req.query.search || '').trim().toLowerCase();

    let logs = [];
    if (!isNeon) {
      const key = getLocalAuditKey(branch);
      logs = (readLocal()[key] || []).slice(0, safeLimit);
    } else {
      const table = getPgAuditTable(branch);
      const r = await getPool().query(`SELECT * FROM ${table} ORDER BY id DESC LIMIT $1`, [safeLimit]);
      logs = r.rows.map(mapAuditLogRow);
    }

    if (categoryFilter && categoryFilter !== 'all') {
      logs = logs.filter((item) => item.category === categoryFilter);
    }
    if (Number.isInteger(actorFilter) && actorFilter > 0) {
      logs = logs.filter((item) => item.actorId === actorFilter);
    }
    if (searchFilter) {
      logs = logs.filter((item) =>
        `${item.actorName} ${item.actionLabel} ${item.targetName} ${item.details}`.toLowerCase().includes(searchFilter)
      );
    }

    res.json({ logs });
  } catch (err) {
    console.error('List audit logs error:', err);
    res.status(500).json({ error: 'تعذر جلب سجل التدقيق الإداري' });
  }
});

async function getSystemSettingsSafe(branch = 'activity') {
  await ensureReady();
  const normBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    const db = readLocal();
    return normalizeSystemSettings(
      normBranch === 'clinic'
        ? db.clinicBranchSettings
        : normBranch === 'system'
          ? db.systemBranchSettings
          : db.systemSettings
    );
  }
  const cached = _settingsCache.get(normBranch);
  if (cached && Date.now() < cached.expiresAt) {
    return cached.value;
  }
  const rowId = normBranch === 'clinic' ? 3 : normBranch === 'system' ? 2 : 1;
  const r = await getPool().query('SELECT data, updated_by_name, updated_at FROM system_settings WHERE id = $1 LIMIT 1', [rowId]);
  const normalized = !r.rows[0]
    ? { ...DEFAULT_SYSTEM_SETTINGS, updatedAt: new Date().toISOString() }
    : normalizeSystemSettings({
        ...(r.rows[0].data || {}),
        updatedByName: r.rows[0].updated_by_name || r.rows[0].data?.updatedByName || '',
        updatedAt: r.rows[0].updated_at ? new Date(r.rows[0].updated_at).toISOString() : r.rows[0].data?.updatedAt,
      });
  _settingsCache.set(normBranch, { value: normalized, expiresAt: Date.now() + SERVER_CACHE_TTL.settings });
  return normalized;
}

app.get('/api/settings', requireAuth, async (req, res) => {
  try {
    const branch = normalizeSystemBranch(req.authBranch);
    const settings = await getSystemSettingsSafe(branch);
    res.json({ settings });
  } catch (err) {
    console.error('Get settings error:', err);
    res.status(500).json({ error: 'تعذر جلب إعدادات المنظومة' });
  }
});

// ===== جدول أماكن التنظيم اليومي لفرع النظام =====
const SYSTEM_DUTY_DAYS_LIST = ['sun', 'mon', 'tue', 'wed', 'thu'];
const getTodayDutyDayKeyServer = () => ({ 0: 'sun', 1: 'mon', 2: 'tue', 3: 'wed', 4: 'thu' }[new Date().getDay()] || null);
const normalizeDutyDaysObj = (raw) => {
  const src = raw && typeof raw === 'object' ? raw : {};
  const out = {};
  for (const d of SYSTEM_DUTY_DAYS_LIST) out[d] = String(src[d] || '').trim().slice(0, 80);
  return out;
};
const loadDutyScheduleMap = async () => {
  const map = new Map();
  if (!isNeon) {
    const db = readLocal();
    const rec = db.systemDutySchedule || {};
    for (const [k, v] of Object.entries(rec)) {
      const sid = Number(k);
      if (!Number.isInteger(sid) || sid <= 0 || !v) continue;
      map.set(sid, { days: normalizeDutyDaysObj(v.days), notes: String(v.notes || '').trim().slice(0, 240), updatedAt: String(v.updatedAt || ''), updatedByName: String(v.updatedByName || '') });
    }
    return map;
  }
  const r = await getPool().query('SELECT student_id, days, notes, updated_by_name, updated_at FROM system_duty_schedule');
  for (const row of r.rows) {
    const sid = Number(row.student_id);
    if (!Number.isInteger(sid) || sid <= 0) continue;
    map.set(sid, { days: normalizeDutyDaysObj(row.days), notes: String(row.notes || '').trim().slice(0, 240), updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : '', updatedByName: String(row.updated_by_name || '') });
  }
  return map;
};
const listSystemBranchActiveStudents = async (settings) => {
  if (!isNeon) {
    const db = readLocal();
    return (db.systemUsers || []).filter((u) => u.isActive !== false && !isMgmt(u.role, settings) && u.username !== 'president').sort((a, b) => String(a.fullName || '').localeCompare(String(b.fullName || ''), 'ar'));
  }
  const r = await getPool().query(`SELECT id, full_name, unit, role, grade_or_dept, username, is_active FROM system_users WHERE is_active = TRUE ORDER BY full_name ASC`);
  return r.rows.filter((u) => !isMgmt(u.role, settings) && u.username !== 'president').map((u) => ({ id: Number(u.id), fullName: String(u.full_name || ''), unit: u.unit, role: u.role, gradeOrDept: String(u.grade_or_dept || '') }));
};

app.get('/api/system-duty-schedule', requireAuth, async (req, res) => {
  try {
    const branch = normalizeSystemBranch(req.authBranch);
    if (branch !== 'system') return res.status(403).json({ error: 'جدول أماكن التنظيم مخصص لفرع النظام فقط' });
    await ensureReady();
    const actor = req.user;
    const settings = await getSystemSettingsSafe('system');
    const canManage = canManageDutySchedule(actor, settings);
    const canEditLocations = canManageDutyLocations(actor);
    const map = await loadDutyScheduleMap();
    const own = map.get(Number(actor.id));
    const empty = { sun: '', mon: '', tue: '', wed: '', thu: '' };
    const mySchedule = {
      studentId: Number(actor.id),
      studentName: actor.fullName,
      unit: actor.unit,
      role: actor.role,
      gradeOrDept: actor.gradeOrDept || '',
      days: own ? { ...own.days } : { ...empty },
      notes: own ? own.notes : '',
      updatedAt: own?.updatedAt,
      updatedByName: own?.updatedByName,
    };
    let entries = [];
    if (canManage) {
      const students = await listSystemBranchActiveStudents(settings);
      entries = students.map((u) => {
        const rec = map.get(Number(u.id));
        return {
          studentId: Number(u.id),
          studentName: u.fullName,
          unit: u.unit,
          role: u.role,
          gradeOrDept: u.gradeOrDept || '',
          days: rec ? { ...rec.days } : { ...empty },
          notes: rec ? rec.notes : '',
          updatedAt: rec?.updatedAt,
          updatedByName: rec?.updatedByName,
        };
      });
    }
    return res.json({ locations: settings.dutyLocations || [], entries, mySchedule, todayDay: getTodayDutyDayKeyServer(), canManage, canEditLocations });
  } catch (err) {
    console.error('Get system duty schedule error:', err);
    return res.status(500).json({ error: 'تعذر جلب جدول أماكن التنظيم' });
  }
});

app.put('/api/system-duty-schedule', requireAuth, async (req, res) => {
  try {
    const branch = normalizeSystemBranch(req.authBranch);
    if (branch !== 'system') return res.status(403).json({ error: 'جدول أماكن التنظيم مخصص لفرع النظام فقط' });
    await ensureReady();
    const actor = req.user;
    const settings = await getSystemSettingsSafe('system');
    const canManage = canManageDutySchedule(actor, settings);
    if (!canManage) return res.status(403).json({ error: 'تعديل جدول أماكن التنظيم متاح للإدارة وأصحاب الصلاحية فقط' });
    const body = req.body || {};
    const rawList = Array.isArray(body.updates) ? body.updates : (body.studentId ? [{ studentId: body.studentId, days: body.days, notes: body.notes }] : []);
    const valid = rawList
      .map((item) => ({ studentId: Number(item.studentId), days: normalizeDutyDaysObj(item.days), notes: String(item.notes || '').trim().slice(0, 240) }))
      .filter((u) => Number.isInteger(u.studentId) && u.studentId > 0);
    if (valid.length === 0) return res.status(400).json({ error: 'لا توجد بيانات صالحة للحفظ' });
    const nowIso = new Date().toISOString();
    if (!isNeon) {
      const db = readLocal();
      db.systemDutySchedule = db.systemDutySchedule || {};
      for (const u of valid) {
        db.systemDutySchedule[String(u.studentId)] = { days: u.days, notes: u.notes, updatedAt: nowIso, updatedByName: actor.fullName };
      }
      writeLocal(db);
    } else {
      const p = getPool();
      for (const u of valid) {
        await p.query(
          `INSERT INTO system_duty_schedule (student_id, days, notes, updated_by_name, updated_at)
           VALUES ($1, $2::jsonb, $3, $4, NOW())
           ON CONFLICT (student_id) DO UPDATE
           SET days = EXCLUDED.days, notes = EXCLUDED.notes, updated_by_name = EXCLUDED.updated_by_name, updated_at = NOW()`,
          [u.studentId, JSON.stringify(u.days), u.notes, actor.fullName]
        );
      }
    }
    await recordAuditLog(actor, {
      category: 'groups',
      action: 'duty_schedule.update',
      actionLabel: 'تحديث جدول أماكن التنظيم',
      targetType: 'duty_schedule',
      targetId: valid.length === 1 ? valid[0].studentId : 0,
      targetName: valid.length === 1 ? `طالب #${valid[0].studentId}` : `${valid.length} طلاب`,
      details: `تم حفظ جدول التنظيم اليومي لـ ${valid.length} طالب`,
    }, 'system');
    const map = await loadDutyScheduleMap();
    const students = await listSystemBranchActiveStudents(settings);
    const empty = { sun: '', mon: '', tue: '', wed: '', thu: '' };
    const entries = students.map((u) => {
      const rec = map.get(Number(u.id));
      return {
        studentId: Number(u.id),
        studentName: u.fullName,
        unit: u.unit,
        role: u.role,
        gradeOrDept: u.gradeOrDept || '',
        days: rec ? { ...rec.days } : { ...empty },
        notes: rec ? rec.notes : '',
        updatedAt: rec?.updatedAt,
        updatedByName: rec?.updatedByName,
      };
    });
    return res.json({ locations: settings.dutyLocations || [], entries, todayDay: getTodayDutyDayKeyServer(), canManage: true, canEditLocations: canManageDutyLocations(actor) });
  } catch (err) {
    console.error('Save system duty schedule error:', err);
    return res.status(500).json({ error: 'تعذر حفظ جدول أماكن التنظيم' });
  }
});

app.put('/api/settings', requireAuth, async (req, res) => {
  try {
    const branch = normalizeSystemBranch(req.authBranch);
    const actor = req.user;
    if (isSecondaryBranch(branch)) {
      const label = BRANCH_LABELS[branch] || 'فرع النظام';
      const rowId = branch === 'clinic' ? 3 : 2;
      const isPres = isBranchPresident(actor);
      const canLocations = branch === 'system' && canManageDutyLocations(actor);
      if (!isPres && !canLocations) {
        return res.status(403).json({
          error: `إعدادات ${label} (الرتب والأقسام${branch === 'system' ? ' وأماكن التنظيم' : ''}) مخصصة لرئيس القسم أو الرئيس المؤسس عبدالرحمن نسيم${branch === 'system' ? ' أو من لديه صلاحية إدارة أماكن التنظيم' : ''}`,
        });
      }
      const body = req.body || {};
      const current = await getSystemSettingsSafe(branch);
      const patch = {};
      if (isPres) {
        if (Array.isArray(body.unitDefinitions)) {
          patch.unitDefinitions = body.unitDefinitions;
        }
        if (Array.isArray(body.roleDefinitions)) {
          patch.roleDefinitions = body.roleDefinitions;
        }
      }
      if (branch === 'system' && canLocations && Array.isArray(body.dutyLocations)) {
        patch.dutyLocations = body.dutyLocations;
      }
      const nowIso = new Date().toISOString();
      const merged = normalizeSystemSettings({
        ...current,
        ...patch,
        updatedByName: actor.fullName,
        updatedAt: nowIso,
      });
      if (!isNeon) {
        const db = readLocal();
        if (branch === 'clinic') {
          db.clinicBranchSettings = merged;
        } else {
          db.systemBranchSettings = merged;
        }
        writeLocal(db);
      } else {
        await getPool().query(
          `INSERT INTO system_settings (id, data, updated_by_name, updated_at)
           VALUES ($3, $1::jsonb, $2, NOW())
           ON CONFLICT (id) DO UPDATE
           SET data = EXCLUDED.data,
               updated_by_name = EXCLUDED.updated_by_name,
               updated_at = NOW()`,
          [JSON.stringify(merged), actor.fullName, rowId]
        );
        invalidateSettingsCache(branch);
      }
      await recordAuditLog(
        actor,
        {
          category: 'settings',
          action: 'settings.update',
          actionLabel: `تحديث إعدادات ${label}`,
          targetType: 'settings',
          targetId: rowId,
          targetName: branch === 'system' ? 'إعدادات الرتب والأقسام وأماكن التنظيم' : `إعدادات ${label}`,
          details: `تحديث إعدادات ${label}`,
        },
        branch
      );
      return res.json({ settings: merged });
    }

    const body = req.body || {};
    const current = await getSystemSettingsSafe('activity');
    if (!canManageSystemSettings(actor, current)) {
      return res.status(403).json({ error: 'تعديل إعدادات المنظومة مخصص للإدارة وأصحاب الصلاحيات المعنية' });
    }
    const hasFullSettingsAccess =
      isSupremePresident(actor) ||
      isMgmt(actor.role, current) ||
      ALL_PERMISSIONS.every((p) => hasPerm(actor, p)) ||
      hasPerm(actor, 'manage_settings');
    const patch = {};
    const changedSections = [];

    if (hasFullSettingsAccess || hasPerm(actor, 'manage_broadcasts')) {
      if (Array.isArray(body.broadcastDepartments)) {
        patch.broadcastDepartments = body.broadcastDepartments;
        changedSections.push('أقسام الإذاعة');
      }
      if (body.defaultBroadcastTime !== undefined) {
        patch.defaultBroadcastTime = body.defaultBroadcastTime;
        changedSections.push('وقت الإذاعة الافتراضي');
      }
    }
    if (hasFullSettingsAccess || hasPerm(actor, 'manage_reports')) {
      if (Array.isArray(body.reportDepartments)) {
        patch.reportDepartments = body.reportDepartments;
        changedSections.push('أقسام التقارير');
      }
      if (Array.isArray(body.reportExecutors)) {
        patch.reportExecutors = body.reportExecutors;
        changedSections.push('منفذو التقارير');
      }
      if (Array.isArray(body.reportJobTitles)) {
        patch.reportJobTitles = body.reportJobTitles;
        changedSections.push('وظائف التوقيع في التقارير');
      }
    }
    if (hasFullSettingsAccess || hasPerm(actor, 'manage_certificates')) {
      if (Array.isArray(body.certificateTypes)) {
        patch.certificateTypes = body.certificateTypes;
        changedSections.push('أنواع الشهادات');
      }
    }
    if (hasFullSettingsAccess || hasPerm(actor, 'manage_directory')) {
      if (body.schoolName !== undefined) {
        patch.schoolName = body.schoolName;
        changedSections.push('اسم المدرسة');
      }
      if (body.defaultDepartmentName !== undefined) {
        patch.defaultDepartmentName = body.defaultDepartmentName;
        changedSections.push('اسم القسم الافتراضي');
      }
      if (body.defaultPrincipalName !== undefined) {
        patch.defaultPrincipalName = body.defaultPrincipalName;
        changedSections.push('اسم مدير المدرسة');
      }
    }
    if (hasFullSettingsAccess || hasPerm(actor, 'manage_activities') || hasPerm(actor, 'review_submissions')) {
      if (Array.isArray(body.initiativeCategories)) {
        patch.initiativeCategories = body.initiativeCategories;
        changedSections.push('مجالات المبادرات');
      }
      if (Array.isArray(body.activityCategories)) {
        patch.activityCategories = body.activityCategories;
        changedSections.push('تصنيفات الأنشطة');
      }
    }
    if (hasFullSettingsAccess) {
      if (body.broadcastAchievementPoints !== undefined) {
        patch.broadcastAchievementPoints = body.broadcastAchievementPoints;
        changedSections.push('نقاط إنجاز الإذاعة');
      }
      if (body.organizationAchievementPoints !== undefined) {
        patch.organizationAchievementPoints = body.organizationAchievementPoints;
        changedSections.push('نقاط إنجاز التنظيم');
      }
      if (body.customAchievementPoints !== undefined) {
        patch.customAchievementPoints = body.customAchievementPoints;
        changedSections.push('نقاط الإنجاز المخصص');
      }
      if (body.initiativeDefaultPoints !== undefined) {
        patch.initiativeDefaultPoints = body.initiativeDefaultPoints;
        changedSections.push('نقاط المبادرة');
      }
      if (body.broadcastAbsencePenalty !== undefined) {
        patch.broadcastAbsencePenalty = body.broadcastAbsencePenalty;
        changedSections.push('خصم غياب الإذاعة');
      }
    }
    if (isBranchPresident(actor)) {
      if (Array.isArray(body.unitDefinitions)) {
        patch.unitDefinitions = body.unitDefinitions;
        changedSections.push('الأقسام واللجان');
      }
      if (Array.isArray(body.roleDefinitions)) {
        patch.roleDefinitions = body.roleDefinitions;
        changedSections.push('الرتب والصفات');
      }
    }

    const nowIso = new Date().toISOString();
    const merged = normalizeSystemSettings({
      ...current,
      ...patch,
      updatedByName: actor.fullName,
      updatedAt: nowIso,
    });

    if (!isNeon) {
      const db = readLocal();
      db.systemSettings = merged;
      writeLocal(db);
    } else {
      await getPool().query(
        `INSERT INTO system_settings (id, data, updated_by_name, updated_at)
         VALUES (1, $1::jsonb, $2, NOW())
         ON CONFLICT (id) DO UPDATE
         SET data = EXCLUDED.data,
             updated_by_name = EXCLUDED.updated_by_name,
             updated_at = NOW()`,
        [JSON.stringify(merged), actor.fullName]
      );
      invalidateSettingsCache('activity');
    }

    await recordAuditLog(actor, {
      category: 'settings',
      action: 'settings.update',
      actionLabel: 'تحديث إعدادات المنظومة',
      targetType: 'settings',
      targetId: 1,
      targetName: 'إعدادات المنظومة',
      details: changedSections.length > 0 ? Array.from(new Set(changedSections)).join(' · ') : 'حفظ الإعدادات العامة',
    });

    res.json({ settings: merged });
  } catch (err) {
    console.error('Update settings error:', err);
    res.status(500).json({ error: 'تعذر حفظ إعدادات المنظومة' });
  }
});

// ==================== VERIFIED QURAN PASSAGE RESOLVER ====================
const SURAH_NAMES = [
  '',
  'الفاتحة', 'البقرة', 'آل عمران', 'النساء', 'المائدة', 'الأنعام', 'الأعراف', 'الأنفال', 'التوبة', 'يونس',
  'هود', 'يوسف', 'الرعد', 'إبراهيم', 'الحجر', 'النحل', 'الإسراء', 'الكهف', 'مريم', 'طه',
  'الأنبياء', 'الحج', 'المؤمنون', 'النور', 'الفرقان', 'الشعراء', 'النمل', 'القصص', 'العنكبوت', 'الروم',
  'لقمان', 'السجدة', 'الأحزاب', 'سبأ', 'فاطر', 'يس', 'الصافات', 'ص', 'الزمر', 'غافر',
  'فصلت', 'الشورى', 'الزخرف', 'الدخان', 'الجاثية', 'الأحقاف', 'محمد', 'الفتح', 'الحجرات', 'ق',
  'الذاريات', 'الطور', 'النجم', 'القمر', 'الرحمن', 'الواقعة', 'الحديد', 'المجادلة', 'الحشر', 'الممتحنة',
  'الصف', 'الجمعة', 'المنافقون', 'التغابن', 'الطلاق', 'التحريم', 'الملك', 'القلم', 'الحاقة', 'المعارج',
  'نوح', 'الجن', 'المزمل', 'المدثر', 'القيامة', 'الإنسان', 'المرسلات', 'النبأ', 'النازعات', 'عبس',
  'التكوير', 'الانفطار', 'المطففين', 'الانشقاق', 'البروج', 'الطارق', 'الأعلى', 'الغاشية', 'الفجر', 'البلد',
  'الشمس', 'الليل', 'الضحى', 'الشرح', 'التين', 'العلق', 'القدر', 'البينة', 'الزلزلة', 'العاديات',
  'القارعة', 'التكاثر', 'العصر', 'الهمزة', 'الفيل', 'قريش', 'الماعون', 'الكوثر', 'الكافرون', 'النصر',
  'المسد', 'الإخلاص', 'الفلق', 'الناس',
];
const ARABIC_INDIC_DIGITS = ['٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩'];
function toArabicDigits(num) {
  return String(num).replace(/\d/g, (d) => ARABIC_INDIC_DIGITS[Number(d)] ?? d);
}
function getSurahArabicName(surahNumber) {
  return SURAH_NAMES[surahNumber] || `السورة رقم ${surahNumber}`;
}
function stripQuranDiacritics(text) {
  return String(text ?? '')
    .replace(/\uFEFF/g, '')
    .replace(/[\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/g, '')
    .replace(/[\u06DE\u06E9]/g, '')
    .trim();
}
function normalizeArabicForMatch(text) {
  return stripQuranDiacritics(text)
    .replace(/[أإآٱ]/g, 'ا')
    .replace(/ى/g, 'ي')
    .replace(/ة/g, 'ه')
    .replace(/ؤ/g, 'و')
    .replace(/ئ/g, 'ي')
    .replace(/[^\u0621-\u064A\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}
function cleanAyahText(surahNumber, numberInSurah, rawText) {
  let cleaned = String(rawText ?? '')
    .replace(/\uFEFF/g, '')
    .replace(/[\u06DE\u06E9]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (surahNumber !== 1 && surahNumber !== 9 && numberInSurah === 1) {
    const basmalahRegex = /^بِسْمِ\s+اللَّهِ\s+الرَّحْمَٰ?نِ\s+الرَّحِيمِ\s+/u;
    if (basmalahRegex.test(cleaned)) {
      cleaned = cleaned.replace(basmalahRegex, '').trim();
    } else {
      const norm = normalizeArabicForMatch(cleaned);
      if (norm.startsWith('بسم الله الرحمن الرحيم ')) {
        const parts = cleaned.split(/\s+/);
        if (parts.length > 4) cleaned = parts.slice(4).join(' ').trim();
      }
    }
  }
  return cleaned;
}
function buildAyahEntry(surahNumber, numberInSurah, rawText) {
  const text = cleanAyahText(surahNumber, numberInSurah, rawText);
  return {
    numberInSurah,
    text,
    normalized: normalizeArabicForMatch(text),
    plainLength: stripQuranDiacritics(text).length,
  };
}
const SURAH_NAME_NORMALIZED_MAP = new Map(
  SURAH_NAMES.slice(1).map((name, idx) => [normalizeArabicForMatch(name), idx + 1])
);
function resolveSurahNumber(surahNumberInput, surahNameInput) {
  const n = Number(surahNumberInput);
  if (Number.isInteger(n) && n >= 1 && n <= 114) return n;
  const rawName = String(surahNameInput ?? '').trim();
  if (!rawName) return null;
  const cleanedName = normalizeArabicForMatch(rawName).replace(/^سوره\s+/, '').trim();
  if (SURAH_NAME_NORMALIZED_MAP.has(cleanedName)) {
    return SURAH_NAME_NORMALIZED_MAP.get(cleanedName) ?? null;
  }
  for (const [normName, num] of SURAH_NAME_NORMALIZED_MAP.entries()) {
    if (cleanedName === normName || cleanedName.endsWith(` ${normName}`)) return num;
  }
  return null;
}
function extractQuotedQuranText(rawSegment) {
  const raw = String(rawSegment ?? '').trim();
  if (!raw) return '';
  const bracketMatches = Array.from(raw.matchAll(/﴿([\s\S]*?)﴾/g))
    .map((m) => m[1].trim())
    .filter(Boolean);
  if (bracketMatches.length > 0) return bracketMatches.join(' ');
  const lines = raw.split('\n').map((l) => l.trim()).filter(Boolean);
  const contentLines = lines.filter((l) => !/الطالب|يتلوها|آيات عطرة/.test(l));
  return contentLines.join(' ');
}
function scoreAyahMatch(queryNorm, ayahNorm) {
  if (!queryNorm || !ayahNorm) return 0;
  if (ayahNorm.includes(queryNorm) && queryNorm.length >= 15) return 0.99;
  if (queryNorm.includes(ayahNorm) && ayahNorm.length >= 15) return 0.96;
  const qWords = queryNorm.split(' ').filter((w) => w.length > 0);
  const aWords = ayahNorm.split(' ').filter((w) => w.length > 0);
  if (qWords.length < 2 || aWords.length === 0) return 0;
  const qWordSet = new Set(qWords);
  const aWordSet = new Set(aWords);
  let commonWords = 0;
  for (const w of aWordSet) {
    if (qWordSet.has(w)) commonWords += 1;
  }
  const recall = commonWords / aWordSet.size;
  const precision = commonWords / qWordSet.size;
  const f1 = recall + precision > 0 ? (2 * recall * precision) / (recall + precision) : 0;
  const qBigrams = new Set();
  for (let i = 0; i < qWords.length - 1; i++) qBigrams.add(`${qWords[i]} ${qWords[i + 1]}`);
  const aBigrams = new Set();
  for (let i = 0; i < aWords.length - 1; i++) aBigrams.add(`${aWords[i]} ${aWords[i + 1]}`);
  let commonBigrams = 0;
  for (const b of aBigrams) {
    if (qBigrams.has(b)) commonBigrams += 1;
  }
  const bigramRecall = aBigrams.size > 0 ? commonBigrams / aBigrams.size : 0;
  const bigramPrecision = qBigrams.size > 0 ? commonBigrams / qBigrams.size : 0;
  const bigramScore = Math.max(
    bigramPrecision + bigramRecall > 0 ? (2 * bigramPrecision * bigramRecall) / (bigramPrecision + bigramRecall) : 0,
    bigramRecall * 0.92
  );
  const baseWordScore = Math.max(f1, recall * 0.88);
  return baseWordScore * 0.45 + bigramScore * 0.55;
}

let fullQuranCache = null;
let fullQuranLoadPromise = null;
let fullQuranLastFailureAt = 0;
const singleSurahCache = new Map();

async function loadFullQuran() {
  if (fullQuranCache) return fullQuranCache;
  if (fullQuranLastFailureAt && Date.now() - fullQuranLastFailureAt < 60_000) return null;
  if (fullQuranLoadPromise) return fullQuranLoadPromise;
  fullQuranLoadPromise = (async () => {
    try {
      const r = await fetch('https://api.alquran.cloud/v1/quran/quran-simple', {
        signal: AbortSignal.timeout(7000),
      });
      if (!r.ok) {
        fullQuranLastFailureAt = Date.now();
        return null;
      }
      const json = await r.json();
      const rawSurahs = json?.data?.surahs;
      if (!Array.isArray(rawSurahs) || rawSurahs.length !== 114) {
        fullQuranLastFailureAt = Date.now();
        return null;
      }
      const parsed = rawSurahs.map((s) => ({
        number: s.number,
        name: getSurahArabicName(s.number),
        ayahs: s.ayahs.map((a) => buildAyahEntry(s.number, a.numberInSurah, a.text)),
      }));
      fullQuranCache = parsed;
      for (const surah of parsed) singleSurahCache.set(surah.number, surah);
      return parsed;
    } catch {
      fullQuranLastFailureAt = Date.now();
      return null;
    } finally {
      fullQuranLoadPromise = null;
    }
  })();
  return fullQuranLoadPromise;
}

async function loadSurahByNumber(surahNumber) {
  if (surahNumber < 1 || surahNumber > 114) return null;
  if (singleSurahCache.has(surahNumber)) return singleSurahCache.get(surahNumber) ?? null;
  const all = await loadFullQuran();
  if (all) return all[surahNumber - 1] ?? null;
  for (const edition of ['quran-simple', 'quran-simple-enhanced']) {
    try {
      const r = await fetch(`https://api.alquran.cloud/v1/surah/${surahNumber}/${edition}`, {
        signal: AbortSignal.timeout(5500),
      });
      if (!r.ok) continue;
      const json = await r.json();
      if (Array.isArray(json?.data?.ayahs) && json.data.ayahs.length > 0) {
        const surah = {
          number: surahNumber,
          name: getSurahArabicName(surahNumber),
          ayahs: json.data.ayahs.map((a) => buildAyahEntry(surahNumber, a.numberInSurah, a.text)),
        };
        singleSurahCache.set(surahNumber, surah);
        return surah;
      }
    } catch {
      // try next edition
    }
  }
  return null;
}

const CURATED_QURAN_TOPICS = [
  {
    key: 'parents',
    pattern: /والد|(?:^|\s)(?:ال)?(?:ام|أم|اب|أب)(?=\s|$)|بر\s+الوالد|عقوق|الأموم|الاموم/,
    surahNumber: 17,
    targetAyah: 23,
    fromAyah: 22,
    toAyah: 25,
    ayahs: [
      { numberInSurah: 22, text: 'لَا تَجْعَلْ مَعَ اللَّهِ إِلَٰهًا آخَرَ فَتَقْعُدَ مَذْمُومًا مَخْذُولًا' },
      { numberInSurah: 23, text: 'وَقَضَىٰ رَبُّكَ أَلَّا تَعْبُدُوا إِلَّا إِيَّاهُ وَبِالْوَالِدَيْنِ إِحْسَانًا ۚ إِمَّا يَبْلُغَنَّ عِنْدَكَ الْكِبَرَ أَحَدُهُمَا أَوْ كِلَاهُمَا فَلَا تَقُلْ لَهُمَا أُفٍّ وَلَا تَنْهَرْهُمَا وَقُلْ لَهُمَا قَوْلًا كَرِيمًا' },
      { numberInSurah: 24, text: 'وَاخْفِضْ لَهُمَا جَنَاحَ الذُّلِّ مِنَ الرَّحْمَةِ وَقُلْ رَبِّ ارْحَمْهُمَا كَمَا رَبَّيَانِي صَغِيرًا' },
      { numberInSurah: 25, text: 'رَبُّكُمْ أَعْلَمُ بِمَا فِي نُفُوسِكُمْ ۚ إِنْ تَكُونُوا صَالِحِينَ فَإِنَّهُ كَانَ لِلْأَوَّابِينَ غَفُورًا' },
    ],
  },
  {
    key: 'knowledge',
    pattern: /(?:^|\s)(?:ال)?علم(?=\s|$)|تعلم|معلم|قراء|كتاب|مدرس|اختبار|نجاح|تفوق|تخرج|دراس|موهب/,
    surahNumber: 96,
    targetAyah: 3,
    fromAyah: 1,
    toAyah: 5,
    ayahs: [
      { numberInSurah: 1, text: 'اقْرَأْ بِاسْمِ رَبِّكَ الَّذِي خَلَقَ' },
      { numberInSurah: 2, text: 'خَلَقَ الْإِنْسَانَ مِنْ عَلَقٍ' },
      { numberInSurah: 3, text: 'اقْرَأْ وَرَبُّكَ الْأَكْرَمُ' },
      { numberInSurah: 4, text: 'الَّذِي عَلَّمَ بِالْقَلَمِ' },
      { numberInSurah: 5, text: 'عَلَّمَ الْإِنْسَانَ مَا لَمْ يَعْلَمْ' },
    ],
  },
  {
    key: 'time',
    pattern: /وقت|تنظيم|انضباط|تأخر|تاجيل|تأجيل|مواظب|حضور|غياب/,
    surahNumber: 103,
    targetAyah: 2,
    fromAyah: 1,
    toAyah: 3,
    ayahs: [
      { numberInSurah: 1, text: 'وَالْعَصْرِ' },
      { numberInSurah: 2, text: 'إِنَّ الْإِنْسَانَ لَفِي خُسْرٍ' },
      { numberInSurah: 3, text: 'إِلَّا الَّذِينَ آمَنُوا وَعَمِلُوا الصَّالِحَاتِ وَتَوَاصَوْا بِالْحَقِّ وَتَوَاصَوْا بِالصَّبْرِ' },
    ],
  },
  {
    key: 'brotherhood',
    pattern: /تنمر|سخري|اخو|أخو|تعاون|غيب[ةه]|نميم|تآخي|صداق|احترام|التنمر|سوء\s+الظن/,
    surahNumber: 49,
    targetAyah: 11,
    fromAyah: 10,
    toAyah: 13,
    ayahs: [
      { numberInSurah: 10, text: 'إِنَّمَا الْمُؤْمِنُونَ إِخْوَةٌ فَأَصْلِحُوا بَيْنَ أَخَوَيْكُمْ ۚ وَاتَّقُوا اللَّهَ لَعَلَّكُمْ تُرْحَمُونَ' },
      { numberInSurah: 11, text: 'يَا أَيُّهَا الَّذِينَ آمَنُوا لَا يَسْخَرْ قَوْمٌ مِنْ قَوْمٍ عَسَىٰ أَنْ يَكُونُوا خَيْرًا مِنْهُمْ وَلَا نِسَاءٌ مِنْ نِسَاءٍ عَسَىٰ أَنْ يَكُنَّ خَيْرًا مِنْهُنَّ ۖ وَلَا تَلْمِزُوا أَنْفُسَكُمْ وَلَا تَنَابَزُوا بِالْأَلْقَابِ ۖ بِئْسَ الِاسْمُ الْفُسُوقُ بَعْدَ الْإِيمَانِ ۚ وَمَنْ لَمْ يَتُبْ فَأُولَٰئِكَ هُمُ الظَّالِمُونَ' },
      { numberInSurah: 12, text: 'يَا أَيُّهَا الَّذِينَ آمَنُوا اجْتَنِبُوا كَثِيرًا مِنَ الظَّنِّ إِنَّ بَعْضَ الظَّنِّ إِثْمٌ ۖ وَلَا تَجَسَّسُوا وَلَا يَغْتَبْ بَعْضُكُمْ بَعْضًا ۚ أَيُحِبُّ أَحَدُكُمْ أَنْ يَأْكُلَ لَحْمَ أَخِيهِ مَيْتًا فَكَرِهْتُمُوهُ ۚ وَاتَّقُوا اللَّهَ ۚ إِنَّ اللَّهَ تَوَّابٌ رَحِيمٌ' },
      { numberInSurah: 13, text: 'يَا أَيُّهَا النَّاسُ إِنَّا خَلَقْنَاكُمْ مِنْ ذَكَرٍ وَأُنْثَىٰ وَجَعَلْنَاكُمْ شُعُوبًا وَقَبَائِلَ لِتَعَارَفُوا ۚ إِنَّ أَكْرَمَكُمْ عِنْدَ اللَّهِ أَتْقَاكُمْ ۚ إِنَّ اللَّهَ عَلِيمٌ خَبِيرٌ' },
    ],
  },
  {
    key: 'truth',
    pattern: /صدق|كذب|كلام|لسان|(?:^|\s)(?:ال)?قول(?=\s|$)|أمان[ةه]|امان[ةه]|سديد|نزاه|مسؤولي/,
    surahNumber: 33,
    targetAyah: 70,
    fromAyah: 70,
    toAyah: 72,
    ayahs: [
      { numberInSurah: 70, text: 'يَا أَيُّهَا الَّذِينَ آمَنُوا اتَّقُوا اللَّهَ وَقُولُوا قَوْلًا سَدِيدًا' },
      { numberInSurah: 71, text: 'يُصْلِحْ لَكُمْ أَعْمَالَكُمْ وَيَغْفِرْ لَكُمْ ذُنُوبَكُمْ ۗ وَمَنْ يُطِعِ اللَّهَ وَرَسُولَهُ فَقَدْ فَازَ فَوْزًا عَظِيمًا' },
      { numberInSurah: 72, text: 'إِنَّا عَرَضْنَا الْأَمَانَةَ عَلَى السَّمَاوَاتِ وَالْأَرْضِ وَالْجِبَالِ فَأَبَيْنَ أَنْ يَحْمِلْنَهَا وَأَشْفَقْنَ مِنْهَا وَحَمَلَهَا الْإِنْسَانُ ۖ إِنَّهُ كَانَ ظَلُومًا جَهُولًا' },
    ],
  },
  {
    key: 'trust',
    pattern: /قياد|(?:^|\s)(?:ال)?عدل(?=\s|$)|حقوق|غش/,
    surahNumber: 4,
    targetAyah: 58,
    fromAyah: 58,
    toAyah: 59,
    ayahs: [
      { numberInSurah: 58, text: 'إِنَّ اللَّهَ يَأْمُرُكُمْ أَنْ تُؤَدُّوا الْأَمَانَاتِ إِلَىٰ أَهْلِهَا وَإِذَا حَكَمْتُمْ بَيْنَ النَّاسِ أَنْ تَحْكُمُوا بِالْعَدْلِ ۚ إِنَّ اللَّهَ نِعِمَّا يَعِظُكُمْ بِهِ ۗ إِنَّ اللَّهَ كَانَ سَمِيعًا بَصِيرًا' },
      { numberInSurah: 59, text: 'يَا أَيُّهَا الَّذِينَ آمَنُوا أَطِيعُوا اللَّهَ وَأَطِيعُوا الرَّسُولَ وَأُولِي الْأَمْرِ مِنْكُمْ ۖ فَإِنْ تَنَازَعْتُمْ فِي شَيْءٍ فَرُدُّوهُ إِلَى اللَّهِ وَالرَّسُولِ إِنْ كُنْتُمْ تُؤْمِنُونَ بِاللَّهِ وَالْيَوْمِ الْآخِرِ ۚ ذَٰلِكَ خَيْرٌ وَأَحْسَنُ تَأْوِيلًا' },
    ],
  },
  {
    key: 'patience',
    pattern: /صبر|ابتلاء|محن|ثبات|تحمل|شدائ/,
    surahNumber: 2,
    targetAyah: 153,
    fromAyah: 152,
    toAyah: 155,
    ayahs: [
      { numberInSurah: 152, text: 'فَاذْكُرُونِي أَذْكُرْكُمْ وَاشْكُرُوا لِي وَلَا تَكْفُرُونِ' },
      { numberInSurah: 153, text: 'يَا أَيُّهَا الَّذِينَ آمَنُوا اسْتَعِينُوا بِالصَّبْرِ وَالصَّلَاةِ ۚ إِنَّ اللَّهَ مَعَ الصَّابِرِينَ' },
      { numberInSurah: 154, text: 'وَلَا تَقُولُوا لِمَنْ يُقْتَلُ فِي سَبِيلِ اللَّهِ أَمْوَاتٌ ۚ بَلْ أَحْيَاءٌ وَلَٰكِنْ لَا تَشْعُرُونَ' },
      { numberInSurah: 155, text: 'وَلَنَبْلُوَنَّكُمْ بِشَيْءٍ مِنَ الْخَوْفِ وَالْجُوعِ وَنَقْصٍ مِنَ الْأَمْوَالِ وَالْأَنْفُسِ وَالثَّمَرَاتِ ۗ وَبَشِّرِ الصَّابِرِينَ' },
    ],
  },
  {
    key: 'health',
    pattern: /(?:^|\s)(?:ال)?صح[ةه]|صحتك|سكري|سمن|غذاء|تغذي|طعام|شراب|فطور|مرض|وقاي|عسل|سهر|رياض|اسنان|أسنان/,
    surahNumber: 7,
    targetAyah: 31,
    fromAyah: 30,
    toAyah: 32,
    ayahs: [
      { numberInSurah: 30, text: 'فَرِيقًا هَدَىٰ وَفَرِيقًا حَقَّ عَلَيْهِمُ الضَّلَالَةُ ۗ إِنَّهُمُ اتَّخَذُوا الشَّيَاطِينَ أَوْلِيَاءَ مِنْ دُونِ اللَّهِ وَيَحْسَبُونَ أَنَّهُمْ مُهْتَدُونَ' },
      { numberInSurah: 31, text: 'يَا بَنِي آدَمَ خُذُوا زِينَتَكُمْ عِنْدَ كُلِّ مَسْجِدٍ وَكُلُوا وَاشْرَبُوا وَلَا تُسْرِفُوا ۚ إِنَّهُ لَا يُحِبُّ الْمُسْرِفِينَ' },
      { numberInSurah: 32, text: 'قُلْ مَنْ حَرَّمَ زِينَةَ اللَّهِ الَّتِي أَخْرَجَ لِعِبَادِهِ وَالطَّيِّبَاتِ مِنَ الرِّزْقِ ۚ قُلْ هِيَ لِلَّذِينَ آمَنُوا فِي الْحَيَاةِ الدُّنْيَا خَالِصَةً يَوْمَ الْقِيَامَةِ ۗ كَذَٰلِكَ نُفَصِّلُ الْآيَاتِ لِقَوْمٍ يَعْلَمُونَ' },
    ],
  },
  {
    key: 'cleanliness',
    pattern: /نظاف|طهار|وضوء|هندام/,
    surahNumber: 74,
    targetAyah: 4,
    fromAyah: 1,
    toAyah: 5,
    ayahs: [
      { numberInSurah: 1, text: 'يَا أَيُّهَا الْمُدَّثِّرُ' },
      { numberInSurah: 2, text: 'قُمْ فَأَنْذِرْ' },
      { numberInSurah: 3, text: 'وَرَبَّكَ فَكَبِّرْ' },
      { numberInSurah: 4, text: 'وَثِيَابَكَ فَطَهِّرْ' },
      { numberInSurah: 5, text: 'وَالرُّجْزَ فَاهْجُرْ' },
    ],
  },
  {
    key: 'forgiveness',
    pattern: /تسامح|(?:^|\s)(?:ال)?عفو(?=\s|$)|صفح|غضب|تآلف/,
    surahNumber: 42,
    targetAyah: 40,
    fromAyah: 40,
    toAyah: 43,
    ayahs: [
      { numberInSurah: 40, text: 'وَجَزَاءُ سَيِّئَةٍ سَيِّئَةٌ مِثْلُهَا ۖ فَمَنْ عَفَا وَأَصْلَحَ فَأَجْرُهُ عَلَى اللَّهِ ۚ إِنَّهُ لَا يُحِبُّ الظَّالِمِينَ' },
      { numberInSurah: 41, text: 'وَلَمَنِ انْتَصَرَ بَعْدَ ظُلْمِهِ فَأُولَٰئِكَ مَا عَلَيْهِمْ مِنْ سَبِيلٍ' },
      { numberInSurah: 42, text: 'إِنَّمَا السَّبِيلُ عَلَى الَّذِينَ يَظْلِمُونَ النَّاسَ وَيَبْغُونَ فِي الْأَرْضِ بِغَيْرِ الْحَقِّ ۚ أُولَٰئِكَ لَهُمْ عَذَابٌ أَلِيمٌ' },
      { numberInSurah: 43, text: 'وَلَمَنْ صَبَرَ وَغَفَرَ إِنَّ ذَٰلِكَ لَمِنْ عَزْمِ الْأُمُورِ' },
    ],
  },
  {
    key: 'gratitude',
    pattern: /شكر|نعم[ةه]|نعم|حفظ\s+النعم|إسراف|اسراف|تبذير/,
    surahNumber: 14,
    targetAyah: 7,
    fromAyah: 6,
    toAyah: 8,
    ayahs: [
      { numberInSurah: 6, text: 'وَإِذْ قَالَ مُوسَىٰ لِقَوْمِهِ اذْكُرُوا نِعْمَةَ اللَّهِ عَلَيْكُمْ إِذْ أَنْجَاكُمْ مِنْ آلِ فِرْعَوْنَ يَسُومُونَكُمْ سُوءَ الْعَذَابِ وَيُذَبِّحُونَ أَبْنَاءَكُمْ وَيَسْتَحْيُونَ نِسَاءَكُمْ ۚ وَفِي ذَٰلِكُمْ بَلَاءٌ مِنْ رَبِّكُمْ عَظِيمٌ' },
      { numberInSurah: 7, text: 'وَإِذْ تَأَذَّنَ رَبُّكُمْ لَئِنْ شَكَرْتُمْ لَأَزِيدَنَّكُمْ ۖ وَلَئِنْ كَفَرْتُمْ إِنَّ عَذَابِي لَشَدِيدٌ' },
      { numberInSurah: 8, text: 'وَقَالَ مُوسَىٰ إِنْ تَكْفُرُوا أَنْتُمْ وَمَنْ فِي الْأَرْضِ جَمِيعًا فَإِنَّ اللَّهَ لَغَنِيٌّ حَمِيدٌ' },
    ],
  },
  {
    key: 'manners',
    pattern: /اخلاق|أخلاق|خلق|تواضع|أدب|ادب|سلوك|قيم/,
    surahNumber: 25,
    targetAyah: 63,
    fromAyah: 63,
    toAyah: 67,
    ayahs: [
      { numberInSurah: 63, text: 'وَعِبَادُ الرَّحْمَٰنِ الَّذِينَ يَمْشُونَ عَلَى الْأَرْضِ هَوْنًا وَإِذَا خَاطَبَهُمُ الْجَاهِلُونَ قَالُوا سَلَامًا' },
      { numberInSurah: 64, text: 'وَالَّذِينَ يَبِيتُونَ لِرَبِّهِمْ سُجَّدًا وَقِيَامًا' },
      { numberInSurah: 65, text: 'وَالَّذِينَ يَقُولُونَ رَبَّنَا اصْرِفْ عَنَّا عَذَابَ جَهَنَّمَ ۖ إِنَّ عَذَابَهَا كَانَ غَرَامًا' },
      { numberInSurah: 66, text: 'إِنَّهَا سَاءَتْ مُسْتَقَرًّا وَمُقَامًا' },
      { numberInSurah: 67, text: 'وَالَّذِينَ إِذَا أَنْفَقُوا لَمْ يُسْرِفُوا وَلَمْ يَقْتُرُوا وَكَانَ بَيْنَ ذَٰلِكَ قَوَامًا' },
    ],
  },
  {
    key: 'homeland',
    pattern: /وطن|تأسيس|مملك[ةه]|(?:^|\s)(?:ال)?أ?من(?=\s|$)|سلام[ةه]|مرور/,
    surahNumber: 14,
    targetAyah: 35,
    fromAyah: 35,
    toAyah: 37,
    ayahs: [
      { numberInSurah: 35, text: 'وَإِذْ قَالَ إِبْرَاهِيمُ رَبِّ اجْعَلْ هَٰذَا الْبَلَدَ آمِنًا وَاجْنُبْنِي وَبَنِيَّ أَنْ نَعْبُدَ الْأَصْنَامَ' },
      { numberInSurah: 36, text: 'رَبِّ إِنَّهُنَّ أَضْلَلْنَ كَثِيرًا مِنَ النَّاسِ ۖ فَمَنْ تَبِعَنِي فَإِنَّهُ مِنِّي ۖ وَمَنْ عَصَانِي فَإِنَّكَ غَفُورٌ رَحِيمٌ' },
      { numberInSurah: 37, text: 'رَبَّنَا إِنِّي أَسْكَنْتُ مِنْ ذُرِّيَّتِي بِوَادٍ غَيْرِ ذِي زَرْعٍ عِنْدَ بَيْتِكَ الْمُحَرَّمِ رَبَّنَا لِيُقِيمُوا الصَّلَاةَ فَاجْعَلْ أَفْئِدَةً مِنَ النَّاسِ تَهْوِي إِلَيْهِمْ وَارْزُقْهُمْ مِنَ الثَّمَرَاتِ لَعَلَّهُمْ يَشْكُرُونَ' },
    ],
  },
  {
    key: 'ramadan',
    pattern: /رمضان|صيام|صوم|تراويح|ليلة القدر/,
    surahNumber: 2,
    targetAyah: 183,
    fromAyah: 183,
    toAyah: 185,
    ayahs: [
      { numberInSurah: 183, text: 'يَا أَيُّهَا الَّذِينَ آمَنُوا كُتِبَ عَلَيْكُمُ الصِّيَامُ كَمَا كُتِبَ عَلَى الَّذِينَ مِنْ قَبْلِكُمْ لَعَلَّكُمْ تَتَّقُونَ' },
      { numberInSurah: 184, text: 'أَيَّامًا مَعْدُودَاتٍ ۚ فَمَنْ كَانَ مِنْكُمْ مَرِيضًا أَوْ عَلَىٰ سَفَرٍ فَعِدَّةٌ مِنْ أَيَّامٍ أُخَرَ ۚ وَعَلَى الَّذِينَ يُطِيقُونَهُ فِدْيَةٌ طَعَامُ مِسْكِينٍ ۖ فَمَنْ تَطَوَّعَ خَيْرًا فَهُوَ خَيْرٌ لَهُ ۚ وَأَنْ تَصُومُوا خَيْرٌ لَكُمْ ۖ إِنْ كُنْتُمْ تَعْلَمُونَ' },
      { numberInSurah: 185, text: 'شَهْرُ رَمَضَانَ الَّذِي أُنْزِلَ فِيهِ الْقُرْآنُ هُدًى لِلنَّاسِ وَبَيِّنَاتٍ مِنَ الْهُدَىٰ وَالْفُرْقَانِ ۚ فَمَنْ شَهِدَ مِنْكُمُ الشَّهْرَ فَلْيَصُمْهُ ۖ وَمَنْ كَانَ مَرِيضًا أَوْ عَلَىٰ سَفَرٍ فَعِدَّةٌ مِنْ أَيَّامٍ أُخَرَ ۗ يُرِيدُ اللَّهُ بِكُمُ الْيُسْرَ وَلَا يُرِيدُ بِكُمُ الْعُسْرَ وَلِتُكْمِلُوا الْعِدَّةَ وَلِتُكَبِّرُوا اللَّهَ عَلَىٰ مَا هَدَاكُمْ وَلَعَلَّكُمْ تَشْكُرُونَ' },
    ],
  },
  {
    key: 'quran',
    pattern: /قرآن|تلاو|تحفيظ|حفظ\s+القرآن/,
    surahNumber: 17,
    targetAyah: 9,
    fromAyah: 9,
    toAyah: 11,
    ayahs: [
      { numberInSurah: 9, text: 'إِنَّ هَٰذَا الْقُرْآنَ يَهْدِي لِلَّتِي هِيَ أَقْوَمُ وَيُبَشِّرُ الْمُؤْمِنِينَ الَّذِينَ يَعْمَلُونَ الصَّالِحَاتِ أَنَّ لَهُمْ أَجْرًا كَبِيرًا' },
      { numberInSurah: 10, text: 'وَأَنَّ الَّذِينَ لَا يُؤْمِنُونَ بِالْآخِرَةِ أَعْتَدْنَا لَهُمْ عَذَابًا أَلِيمًا' },
      { numberInSurah: 11, text: 'وَيَدْعُ الْإِنْسَانُ بِالشَّرِّ دُعَاءَهُ بِالْخَيْرِ ۖ وَكَانَ الْإِنْسَانُ عَجُولًا' },
    ],
  },
  {
    key: 'optimism',
    pattern: /تفاؤل|(?:^|\s)(?:ال)?أ?مل(?=\s|$)|طموح|عزيم|هم[ةه]|إيجاب|ايجاب/,
    surahNumber: 94,
    targetAyah: 5,
    fromAyah: 1,
    toAyah: 8,
    ayahs: [
      { numberInSurah: 1, text: 'أَلَمْ نَشْرَحْ لَكَ صَدْرَكَ' },
      { numberInSurah: 2, text: 'وَوَضَعْنَا عَنْكَ وِزْرَكَ' },
      { numberInSurah: 3, text: 'الَّذِي أَنْقَضَ ظَهْرَكَ' },
      { numberInSurah: 4, text: 'وَرَفَعْنَا لَكَ ذِكْرَكَ' },
      { numberInSurah: 5, text: 'فَإِنَّ مَعَ الْعُسْرِ يُسْرًا' },
      { numberInSurah: 6, text: 'إِنَّ مَعَ الْعُسْرِ يُسْرًا' },
      { numberInSurah: 7, text: 'فَإِذَا فَرَغْتَ فَانْصَبْ' },
      { numberInSurah: 8, text: 'وَإِلَىٰ رَبِّكَ فَارْغَبْ' },
    ],
  },
  {
    key: 'prayer',
    pattern: /صلا[ةه]|صلو|مسجد|فجر|خشوع|ذكر\s+الله/,
    surahNumber: 29,
    targetAyah: 45,
    fromAyah: 44,
    toAyah: 46,
    ayahs: [
      { numberInSurah: 44, text: 'خَلَقَ اللَّهُ السَّمَاوَاتِ وَالْأَرْضَ بِالْحَقِّ ۚ إِنَّ فِي ذَٰلِكَ لَآيَةً لِلْمُؤْمِنِينَ' },
      { numberInSurah: 45, text: 'اتْلُ مَا أُوحِيَ إِلَيْكَ مِنَ الْكِتَابِ وَأَقِمِ الصَّلَاةَ ۖ إِنَّ الصَّلَاةَ تَنْهَىٰ عَنِ الْفَحْشَاءِ وَالْمُنْكَرِ ۗ وَلَذِكْرُ اللَّهِ أَكْبَرُ ۗ وَاللَّهُ يَعْلَمُ مَا تَصْنَعُونَ' },
      { numberInSurah: 46, text: 'وَلَا تُجَادِلُوا أَهْلَ الْكِتَابِ إِلَّا بِالَّتِي هِيَ أَحْسَنُ إِلَّا الَّذِينَ ظَلَمُوا مِنْهُمْ ۖ وَقُولُوا آمَنَّا بِالَّذِي أُنْزِلَ إِلَيْنَا وَأُنْزِلَ إِلَيْكُمْ وَإِلَٰهُنَا وَإِلَٰهُكُمْ وَاحِدٌ وَنَحْنُ لَهُ مُسْلِمُونَ' },
    ],
  },
  {
    key: 'work',
    pattern: /(?:^|\s)(?:ال)?عمل(?=\s|$)|إتقان|اتقان|اجتهاد|تطوع|مهن|إنجاز|انجاز|مبادر|نشاط/,
    surahNumber: 9,
    targetAyah: 105,
    fromAyah: 104,
    toAyah: 106,
    ayahs: [
      { numberInSurah: 104, text: 'أَلَمْ يَعْلَمُوا أَنَّ اللَّهَ هُوَ يَقْبَلُ التَّوْبَةَ عَنْ عِبَادِهِ وَيَأْخُذُ الصَّدَقَاتِ وَأَنَّ اللَّهَ هُوَ التَّوَّابُ الرَّحِيمُ' },
      { numberInSurah: 105, text: 'وَقُلِ اعْمَلُوا فَسَيَرَى اللَّهُ عَمَلَكُمْ وَرَسُولُهُ وَالْمُؤْمِنُونَ ۖ وَسَتُرَدُّونَ إِلَىٰ عَالِمِ الْغَيْبِ وَالشَّهَادَةِ فَيُنَبِّئُكُمْ بِمَا كُنْتُمْ تَعْمَلُونَ' },
      { numberInSurah: 106, text: 'وَآخَرُونَ مُرْجَوْنَ لِأَمْرِ اللَّهِ إِمَّا يُعَذِّبُهُمْ وَإِمَّا يَتُوبُ عَلَيْهِمْ ۗ وَاللَّهُ عَلِيمٌ حَكِيمٌ' },
    ],
  },
  {
    key: 'compassion',
    pattern: /رحم[ةه]|رفق|لين|لطف|إحسان|احسان|تطوع|(?:^|\s)(?:ال)?خير(?=\s|$)/,
    surahNumber: 3,
    targetAyah: 159,
    fromAyah: 158,
    toAyah: 160,
    ayahs: [
      { numberInSurah: 158, text: 'وَلَئِنْ مُتُّمْ أَوْ قُتِلْتُمْ لَإِلَى اللَّهِ تُحْشَرُونَ' },
      { numberInSurah: 159, text: 'فَبِمَا رَحْمَةٍ مِنَ اللَّهِ لِنْتَ لَهُمْ ۖ وَلَوْ كُنْتَ فَظًّا غَلِيظَ الْقَلْبِ لَانْفَضُّوا مِنْ حَوْلِكَ ۖ فَاعْفُ عَنْهُمْ وَاسْتَغْفِرْ لَهُمْ وَشَاوِرْهُمْ فِي الْأَمْرِ ۖ فَإِذَا عَزَمْتَ فَتَوَكَّلْ عَلَى اللَّهِ ۚ إِنَّ اللَّهَ يُحِبُّ الْمُتَوَكِّلِينَ' },
      { numberInSurah: 160, text: 'إِنْ يَنْصُرْكُمُ اللَّهُ فَلَا غَالِبَ لَكُمْ ۖ وَإِنْ يَخْذُلْكُمْ فَمَنْ ذَا الَّذِي يَنْصُرُكُمْ مِنْ بَعْدِهِ ۗ وَعَلَى اللَّهِ فَلْيَتَوَكَّلِ الْمُؤْمِنُونَ' },
    ],
  },
  {
    key: 'environment',
    pattern: /بيئ|تشجير|زراع|شجر|(?:^|\s)(?:ال)?ماء(?=\s|$)|نبات|طبيع/,
    surahNumber: 6,
    targetAyah: 141,
    fromAyah: 141,
    toAyah: 142,
    ayahs: [
      { numberInSurah: 141, text: 'وَهُوَ الَّذِي أَنْشَأَ جَنَّاتٍ مَعْرُوشَاتٍ وَغَيْرَ مَعْرُوشَاتٍ وَالنَّخْلَ وَالزَّرْعَ مُخْتَلِفًا أُكُلُهُ وَالزَّيْتُونَ وَالرُّمَّانَ مُتَشَابِهًا وَغَيْرَ مُتَشَابِهٍ ۚ كُلُوا مِنْ ثَمَرِهِ إِذَا أَثْمَرَ وَآتُوا حَقَّهُ يَوْمَ حَصَادِهِ ۖ وَلَا تُسْرِفُوا ۚ إِنَّهُ لَا يُحِبُّ الْمُسْرِفِينَ' },
      { numberInSurah: 142, text: 'وَمِنَ الْأَنْعَامِ حَمُولَةً وَفَرْشًا ۚ كُلُوا مِمَّا رَزَقَكُمُ اللَّهُ وَلَا تَتَّبِعُوا خُطُوَاتِ الشَّيْطَانِ ۚ إِنَّهُ لَكُمْ عَدُوٌّ مُبِينٌ' },
    ],
  },
  {
    key: 'justice',
    pattern: /إحسان|عدل|قربى|صلة\s+الرحم|تواصل|أسر|اسر/,
    surahNumber: 16,
    targetAyah: 90,
    fromAyah: 90,
    toAyah: 92,
    ayahs: [
      { numberInSurah: 90, text: 'إِنَّ اللَّهَ يَأْمُرُ بِالْعَدْلِ وَالْإِحْسَانِ وَإِيتَاءِ ذِي الْقُرْبَىٰ وَيَنْهَىٰ عَنِ الْفَحْشَاءِ وَالْمُنْكَرِ وَالْبَغْيِ ۚ يَعِظُكُمْ لَعَلَّكُمْ تَذَكَّرُونَ' },
      { numberInSurah: 91, text: 'وَأَوْفُوا بِعَهْدِ اللَّهِ إِذَا عَاهَدْتُمْ وَلَا تَنْقُضُوا الْأَيْمَانَ بَعْدَ تَوْكِيدِهَا وَقَدْ جَعَلْتُمُ اللَّهَ عَلَيْكُمْ كَفِيلًا ۚ إِنَّ اللَّهَ يَعْلَمُ مَا تَفْعَلُونَ' },
      { numberInSurah: 92, text: 'وَلَا تَكُونُوا كَالَّتِي نَقَضَتْ غَزْلَهَا مِنْ بَعْدِ قُوَّةٍ أَنْكَاثًا تَتَّخِذُونَ أَيْمَانَكُمْ دَخَلًا بَيْنَكُمْ أَنْ تَكُونَ أُمَّةٌ هِيَ أَرْبَىٰ مِنْ أُمَّةٍ ۚ إِنَّمَا يَبْلُوكُمُ اللَّهُ بِهِ ۚ وَلَيُبَيِّنَنَّ لَكُمْ يَوْمَ الْقِيَامَةِ مَا كُنْتُمْ فِيهِ تَخْتَلِفُونَ' },
    ],
  },
];

function matchCuratedQuranTopic(topic) {
  const clean = normalizeArabicForMatch(topic);
  for (const entry of CURATED_QURAN_TOPICS) {
    if (entry.pattern.test(topic) || entry.pattern.test(clean)) return entry;
  }
  return CURATED_QURAN_TOPICS[2];
}

function selectPassageRange(ayahs, targetAyahNumber) {
  const total = ayahs.length;
  const center = Math.max(1, Math.min(total, targetAyahNumber));
  let from = center;
  let to = center;
  const rangePlainLen = (f, t) => {
    let sum = 0;
    for (let i = f; i <= t; i++) sum += ayahs[i - 1]?.plainLength ?? 0;
    return sum;
  };
  if (from > 1) {
    const nextLen = rangePlainLen(from - 1, to);
    if (nextLen <= 680 || ayahs[center - 1].plainLength < 300) from -= 1;
  }
  if (to < total) {
    const nextLen = rangePlainLen(from, to + 1);
    if (nextLen <= 760 || (to === center && nextLen <= 860)) to += 1;
  }
  while (to - from + 1 < 6 && rangePlainLen(from, to) < 280) {
    const canForward = to < total && rangePlainLen(from, to + 1) <= 620;
    const canBackward = from > 1 && rangePlainLen(from - 1, to) <= 620;
    if (canForward) to += 1;
    else if (canBackward) from -= 1;
    else break;
  }
  if (to === total && from > 1 && rangePlainLen(from, to) < 340 && rangePlainLen(from - 1, to) <= 620) {
    from -= 1;
  }
  while (from === 1 && to < total && to < 3 && rangePlainLen(from, to + 1) <= 650) {
    to += 1;
  }
  return { fromAyah: from, toAyah: to, slice: ayahs.slice(from - 1, to) };
}

async function resolveVerifiedQuranPassage(params) {
  const quoteText =
    String(params.quranRef?.excerptHint ?? '').trim() ||
    extractQuotedQuranText(params.rawQuranSegment);
  const quoteNorm = normalizeArabicForMatch(quoteText);
  const allSurahs = await loadFullQuran();

  const trySurahAndAyah = async (surahNum, ayahNum) => {
    const surah = (allSurahs ? allSurahs[surahNum - 1] : null) ?? (await loadSurahByNumber(surahNum));
    if (!surah || surah.ayahs.length === 0) return null;
    const validAyah =
      typeof ayahNum === 'number' && Number.isInteger(ayahNum) && ayahNum >= 1 && ayahNum <= surah.ayahs.length
        ? ayahNum
        : null;
    if (quoteNorm.split(' ').filter(Boolean).length >= 3) {
      let bestAyahInSurah = validAyah ?? 1;
      let bestScoreInSurah = validAyah ? scoreAyahMatch(quoteNorm, surah.ayahs[validAyah - 1].normalized) : 0;
      for (const a of surah.ayahs) {
        const s = scoreAyahMatch(quoteNorm, a.normalized);
        if (s > bestScoreInSurah + 0.05) {
          bestScoreInSurah = s;
          bestAyahInSurah = a.numberInSurah;
        }
      }
      if (bestScoreInSurah >= 0.42) return { surah, targetAyah: bestAyahInSurah, score: bestScoreInSurah };
      return null;
    }
    if (validAyah !== null) return { surah, targetAyah: validAyah, score: 0.5 };
    return null;
  };

  const primarySurahNum = resolveSurahNumber(params.quranRef?.surahNumber, params.quranRef?.surahName);
  if (primarySurahNum !== null) {
    const primaryAyahNum = Number(params.quranRef?.ayahNumber);
    const match = await trySurahAndAyah(
      primarySurahNum,
      Number.isInteger(primaryAyahNum) ? primaryAyahNum : undefined
    );
    if (match && match.score >= 0.42) {
      const range = selectPassageRange(match.surah.ayahs, match.targetAyah);
      return {
        surahNumber: match.surah.number,
        surahName: match.surah.name,
        targetAyah: match.targetAyah,
        fromAyah: range.fromAyah,
        toAyah: range.toAyah,
        ayahs: range.slice.map((a) => ({ numberInSurah: a.numberInSurah, text: a.text })),
        source: allSurahs ? 'full_quran_cache' : 'surah_api',
      };
    }
  }

  if (allSurahs && quoteNorm.split(' ').filter(Boolean).length >= 3) {
    let bestGlobal = null;
    for (const surah of allSurahs) {
      for (const a of surah.ayahs) {
        const s = scoreAyahMatch(quoteNorm, a.normalized);
        if (s > (bestGlobal?.score ?? 0)) bestGlobal = { surah, targetAyah: a.numberInSurah, score: s };
      }
    }
    if (bestGlobal && bestGlobal.score >= 0.54) {
      const range = selectPassageRange(bestGlobal.surah.ayahs, bestGlobal.targetAyah);
      return {
        surahNumber: bestGlobal.surah.number,
        surahName: bestGlobal.surah.name,
        targetAyah: bestGlobal.targetAyah,
        fromAyah: range.fromAyah,
        toAyah: range.toAyah,
        ayahs: range.slice.map((a) => ({ numberInSurah: a.numberInSurah, text: a.text })),
        source: 'full_quran_cache',
      };
    }
  }

  const curated = matchCuratedQuranTopic(params.topic);
  const curatedPatternMatched =
    curated.pattern.test(params.topic) || curated.pattern.test(normalizeArabicForMatch(params.topic));

  if (!curatedPatternMatched) {
    const refList = [
      ...(params.quranRef ? [params.quranRef] : []),
      ...(Array.isArray(params.quranCandidates) ? params.quranCandidates : []),
    ];
    for (const ref of refList) {
      const sNum = resolveSurahNumber(ref.surahNumber, ref.surahName);
      const aNum = Number(ref.ayahNumber);
      if (sNum !== null && Number.isInteger(aNum) && aNum >= 1) {
        if (sNum === 1 && aNum === 1 && !/فاتح/.test(params.topic)) continue;
        const surah = (allSurahs ? allSurahs[sNum - 1] : null) ?? (await loadSurahByNumber(sNum));
        if (surah && aNum <= surah.ayahs.length) {
          const range = selectPassageRange(surah.ayahs, aNum);
          return {
            surahNumber: surah.number,
            surahName: surah.name,
            targetAyah: aNum,
            fromAyah: range.fromAyah,
            toAyah: range.toAyah,
            ayahs: range.slice.map((a) => ({ numberInSurah: a.numberInSurah, text: a.text })),
            source: allSurahs ? 'full_quran_cache' : 'surah_api',
          };
        }
      }
    }
  }

  const curatedSurah =
    (allSurahs ? allSurahs[curated.surahNumber - 1] : null) ?? (await loadSurahByNumber(curated.surahNumber));
  if (curatedSurah && curated.targetAyah <= curatedSurah.ayahs.length) {
    const range = selectPassageRange(curatedSurah.ayahs, curated.targetAyah);
    return {
      surahNumber: curatedSurah.number,
      surahName: curatedSurah.name,
      targetAyah: curated.targetAyah,
      fromAyah: range.fromAyah,
      toAyah: range.toAyah,
      ayahs: range.slice.map((a) => ({ numberInSurah: a.numberInSurah, text: a.text })),
      source: allSurahs ? 'full_quran_cache' : 'surah_api',
    };
  }

  return {
    surahNumber: curated.surahNumber,
    surahName: getSurahArabicName(curated.surahNumber),
    targetAyah: curated.targetAyah,
    fromAyah: curated.fromAyah,
    toAyah: curated.toAyah,
    ayahs: curated.ayahs,
    source: 'curated_fallback',
  };
}

async function formatVerifiedQuranBroadcastSegment(params) {
  const passage = await resolveVerifiedQuranPassage(params);
  const rawFirstLine = String(params.rawQuranSegment ?? '')
    .split('\n')
    .map((l) => l.trim())
    .find((l) => /الطالب/.test(l) && !/[﴿﴾]/.test(l));
  const introLine =
    rawFirstLine || 'خير ما نبدأ به إذاعتنا آيات عطرة من القرآن الكريم، يتلوها على مسامعكم الطالب............';
  const rangeLabel =
    passage.fromAyah === passage.toAyah
      ? `الآية ${toArabicDigits(passage.fromAyah)}`
      : `الآيات ${toArabicDigits(passage.fromAyah)} - ${toArabicDigits(passage.toAyah)}`;
  const versesText = passage.ayahs.map((a) => `${a.text} (${toArabicDigits(a.numberInSurah)})`).join(' ');
  return `${introLine}\n\nمن سورة ${passage.surahName} (${rangeLabel}):\n﴿${versesText}﴾`;
}

app.post('/api/broadcasts/generate', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_broadcasts')) {
      return res.status(403).json({ error: 'توليد الإذاعات مخصص لأصحاب صلاحية الإذاعة فقط' });
    }
    const topic = String(req.body?.title || '').trim();
    if (!topic) return res.status(400).json({ error: 'يرجى كتابة عنوان الإذاعة أولاً' });

    const prompt = `اكتب إذاعة مدرسية كاملة للمرحلة المتوسطة بعنوان/موضوع: "${topic}"
بنفس الأسلوب والترتيب التالي بالضبط، مع التزام حتمي بترك سطر فاضي (سطرين \\n\\n) مباشرة بعد كل عبارة تذكر اسم الطالب (الطالب.........) قبل بدء الآية أو الحديث أو الكلمة أو النقاط:
1- المقدمة: تبدأ بـ "بسم الله الرحمن الرحيم، والصلاة والسلام على أشرف الأنبياء والمرسلين سيدنا محمد وعلى آله وصحبه أجمعين.\nمديرنا الفاضل، معلمينا الكرام، زملائي الطلاب، السلام عليكم ورحمة الله وبركاته." ثم تعريف جميل وواضح بموضوع الإذاعة.
2- القرآن الكريم: السطر الأول "خير ما نبدأ به إذاعتنا آيات عطرة من القرآن الكريم، يتلوها على مسامعكم الطالب............" ثم سطر فاضي (\\n\\n) ثم ضع في حقل quranRef رقم السورة ورقم الآية الصحيحين بدقة تامة (ولا تخترع نص آية من الذاكرة، وسيقوم الخادم بجلب نص الآيات الموثق من المصحف مع آيات قبلها وبعدها تلقائياً).
3- الحديث الشريف: السطر الأول "والآن مع الحديث الشريف والطالب............" ثم سطر فاضي (\\n\\n) ثم "قال رسول الله ﷺ: «...»." بحديث نبوي صحيح أو مشهور مناسب للموضوع دون تحريف.
4- كلمة الصباح: السطر الأول "والآن مع كلمة الصباح والطالب............" ثم سطر فاضي (\\n\\n) ثم كلمة مفيدة ومبسطة لطلاب المرحلة المتوسطة عن الموضوع.
5- هل تعلم؟: السطر الأول "والآن مع فقرة هل تعلم والطالب............" ثم سطر فاضي (\\n\\n) ثم 3 نقاط تبدأ كل نقطة بـ "• هل تعلم أن ...؟".
6- الخاتمة: تبدأ بـ "وفي ختام إذاعتنا المدرسية، ..." مع خلاصة وتوصية وتنتهي بـ "والسلام عليكم ورحمة الله وبركاته."

أعد النتيجة بصيغة JSON فقط بهذا الشكل الدقيق دون أي كلام قبله أو بعده:
{
  "title": "إذاعة مدرسية عن ...",
  "theme": "موضوع مختصر",
  "quranRef": {
    "surahNumber": 17,
    "ayahNumber": 23,
    "surahName": "الإسراء",
    "excerptHint": "جزء من نص الآية المقصودة للتحقق"
  },
  "quranCandidates": [
    { "surahNumber": 17, "ayahNumber": 23, "surahName": "الإسراء" }
  ],
  "segments": {
    "intro": "...",
    "quran": "خير ما نبدأ به إذاعتنا آيات عطرة من القرآن الكريم، يتلوها على مسامعكم الطالب............",
    "hadith": "...",
    "morningWord": "...",
    "didYouKnow": "...",
    "closing": "..."
  }
}`;

    const parsed = await runGroqJsonPrompt(
      'أنت معد إذاعات مدرسية للمرحلة المتوسطة باللغة العربية الفصحى السليمة. تلتزم بدقة أرقام السور والآيات في القرآن الكريم ودقة الأحاديث النبوية وتترك دائماً سطراً فاضياً بعد كل سطر يذكر فيه الطالب، وتعيد الإخراج بصيغة JSON فقط.',
      prompt,
      { temperature: 0.35 }
    );
    const verifiedQuran = await formatVerifiedQuranBroadcastSegment({
      topic,
      quranRef: parsed.quranRef,
      quranCandidates: parsed.quranCandidates,
      rawQuranSegment: parsed.segments?.quran,
    });
    res.json({
      title: parsed.title || `إذاعة مدرسية عن ${topic}`,
      theme: parsed.theme || topic,
      segments: {
        intro: formatBroadcastIntroBlessing(parsed.segments?.intro || ''),
        quran: formatBroadcastSegmentSpacing(verifiedQuran),
        hadith: formatBroadcastSegmentSpacing(parsed.segments?.hadith || ''),
        morningWord: formatBroadcastSegmentSpacing(parsed.segments?.morningWord || ''),
        didYouKnow: formatBroadcastSegmentSpacing(parsed.segments?.didYouKnow || ''),
        closing: formatBroadcastSegmentSpacing(parsed.segments?.closing || ''),
      },
    });
  } catch (err) {
    if (err?.message === 'NO_GROQ_KEY') {
      return res.status(400).json({ error: 'مفتاح GROQ_API_KEY غير مضاف في متغيرات البيئة' });
    }
    res.status(502).json({ error: err?.message || 'تعذر توليد الإذاعة حالياً' });
  }
});

app.get('/api/broadcasts', requireAuth, async (req, res) => {
  try {
    const canReadBroadcasts =
      hasPerm(req.user, 'manage_broadcasts') ||
      hasPerm(req.user, 'manage_broadcast_teams') ||
      hasPerm(req.user, 'manage_broadcast_attendance') ||
      hasPerm(req.user, 'manage_reports') ||
      hasPerm(req.user, 'view_monitoring');
    if (!canReadBroadcasts) {
      return res.status(403).json({ error: 'الاطلاع على الإذاعات مخصص لأصحاب الصلاحيات الإذاعية أو المتابعة' });
    }
    await ensureReady();
    if (!isNeon) {
      return res.json({ broadcasts: sortBroadcastsNewestFirst(readLocal().broadcasts) });
    }
    const r = await getPool().query('SELECT * FROM broadcasts ORDER BY air_date DESC, id DESC');
    res.json({ broadcasts: sortBroadcastsNewestFirst(r.rows.map(mapBroadcast)) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب جدول الإذاعات' });
  }
});

const ALLOWED_BROADCAST_STATUSES = [
  'draft',
  'pending_approval',
  'approved',
  'aired',
  'not_executed',
  'returned',
];

const BROADCAST_ROLE_DISPLAY_LABELS = {
  intro: 'المقدمة',
  quran: 'القرآن الكريم',
  hadith: 'الحديث الشريف',
  morningWord: 'كلمة الصباح',
  didYouKnow: 'هل تعلم',
  closing: 'الخاتمة',
  presenter: 'مقدم فقرة',
  backup: 'احتياط',
};

app.post('/api/broadcasts', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_broadcasts')) {
      return res.status(403).json({ error: 'إضافة الإذاعات مخصصة لأصحاب صلاحية الإذاعة فقط' });
    }
    await ensureReady();
    const {
      title,
      department,
      airDate,
      airTime,
      theme,
      presenters,
      status: requestedStatus,
      teamId,
      teamName: requestedTeamName,
      assignTeamMembers,
      segments,
    } = req.body || {};
    const sysSettings = await getSystemSettingsSafe();
    const resolvedAirDate = String(airDate || '').trim() || getTomorrowHijriDate();
    const resolvedAirTime = String(airTime || '').trim() || sysSettings.defaultBroadcastTime || '07:15';
    if (!title || !resolvedAirTime) return res.status(400).json({ error: 'يرجى إدخال عنوان الإذاعة ووقت البث' });
    if (requestedStatus !== undefined && !ALLOWED_BROADCAST_STATUSES.includes(requestedStatus)) {
      return res.status(400).json({ error: 'حالة الإذاعة غير صالحة' });
    }

    const numericTeamId = teamId !== undefined && teamId !== null && Number(teamId) > 0 ? Number(teamId) : null;
    const allTeams = numericTeamId ? await listBroadcastTeamsSafe() : [];
    const targetTeam = numericTeamId ? allTeams.find((t) => Number(t.id) === numericTeamId) || null : null;
    if (numericTeamId && !targetTeam) {
      return res.status(404).json({ error: 'فريق الإذاعة المحدد غير موجود' });
    }

    let allUsers = [];
    if (targetTeam) {
      if (!isNeon) {
        allUsers = readLocal().users || [];
      } else {
        const uR = await getPool().query('SELECT * FROM users ORDER BY id ASC');
        allUsers = uR.rows.map(mapUser);
      }
    }
    const userById = new Map(allUsers.map((u) => [u.id, u]));

    let resolvedPresenters = String(presenters ?? '').trim();
    if (!resolvedPresenters && targetTeam && Array.isArray(targetTeam.members) && targetTeam.members.length > 0) {
      resolvedPresenters = targetTeam.members
        .map((m) => {
          const mu = userById.get(m.userId);
          if (!mu) return null;
          const rLabel = BROADCAST_ROLE_DISPLAY_LABELS[m.roleKey] || 'مشارك';
          return `${rLabel}: ${mu.fullName}`;
        })
        .filter(Boolean)
        .join(' · ');
    }

    const safeDepartment = String(department || '').trim() || targetTeam?.department || sysSettings.defaultDepartmentName || 'النشاط الطلابي';
    const autoApprove = req.user.role === 'president' || req.user.role === 'vice_president';
    const status = requestedStatus || (autoApprove ? 'approved' : 'pending_approval');
    const reviewNote =
      status === 'not_executed'
        ? 'تم تحديدها يدوياً كإذاعة لم يتم تنفيذها'
        : status === 'approved'
          ? 'معتمدة مباشرة'
          : 'بانتظار مراجعة واعتماد القيادة';
    const segs = {
      intro:
        segments?.intro ||
        'بسم الله الرحمن الرحيم، والصلاة والسلام على أشرف الأنبياء والمرسلين سيدنا محمد وعلى آله وصحبه أجمعين، نبدأ معكم إذاعتنا الصباحية.',
      quran: segments?.quran || 'آيات عطرة من القرآن الكريم.',
      hadith: segments?.hadith || 'الحديث الشريف.',
      morningWord: segments?.morningWord || 'كلمة الصباح.',
      didYouKnow: segments?.didYouKnow || 'فقرة هل تعلم.',
      closing: segments?.closing || 'شكراً لحسن استماعكم.',
    };

    let created;
    if (!isNeon) {
      const db = readLocal();
      db.counters.broadcasts += 1;
      created = {
        id: db.counters.broadcasts,
        title: title.trim(),
        department: safeDepartment,
        airDate: resolvedAirDate,
        airTime: resolvedAirTime,
        theme: theme || 'عام',
        presenters: resolvedPresenters,
        supervisorName: isMgmt(req.user.role, sysSettings) ? req.user.fullName : 'الإدارة',
        teamId: targetTeam ? targetTeam.id : null,
        teamName: targetTeam ? targetTeam.name : String(requestedTeamName || '').trim(),
        status,
        officerChecked: false,
        reviewNote,
        segments: segs,
        createdAt: new Date().toISOString(),
      };
      db.broadcasts.unshift(created);
      writeLocal(db);
    } else {
      const r = await getPool().query(
        `INSERT INTO broadcasts (title, department, air_date, air_time, theme, presenters, supervisor_name, team_id, team_name, status, review_note, segments)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb) RETURNING *`,
        [
          title.trim(),
          safeDepartment,
          resolvedAirDate,
          resolvedAirTime,
          theme || 'عام',
          resolvedPresenters,
          isMgmt(req.user.role, sysSettings) ? req.user.fullName : 'الإدارة',
          targetTeam ? targetTeam.id : null,
          targetTeam ? targetTeam.name : String(requestedTeamName || '').trim(),
          status,
          reviewNote,
          JSON.stringify(segs),
        ]
      );
      created = mapBroadcast(r.rows[0]);
    }

    let assignedCount = 0;
    if (targetTeam && assignTeamMembers) {
      const usedSegments = new Set();
      const assignedStudents = new Set();
      const validSegmentKeys = new Set(BROADCAST_SEGMENT_OPTIONS.map((s) => s.key));
      const todayDate = getRiyadhTodayDate();

      const eligibleMembers = (targetTeam.members || []).filter((m) => {
        const u = userById.get(m.userId);
        return Boolean(u && u.isActive && !isExemptUnit(u) && !isMgmt(u.role, sysSettings));
      });

      const enqueueMember = async (memberUser, segKey) => {
        const segMeta = BROADCAST_SEGMENT_OPTIONS.find((s) => s.key === segKey);
        if (!segMeta) return;
        usedSegments.add(segKey);
        assignedStudents.add(memberUser.id);
        if (!isNeon) {
          const db = readLocal();
          db.counters.broadcastParticipations = (db.counters.broadcastParticipations || 0) + 1;
          db.broadcastParticipations.unshift({
            id: db.counters.broadcastParticipations,
            broadcastId: created.id,
            broadcastTitle: created.title,
            broadcastAirDate: created.airDate,
            studentId: memberUser.id,
            studentName: memberUser.fullName,
            studentCode: memberUser.memberCode,
            studentUnit: memberUser.unit,
            segmentKey: segMeta.key,
            segmentLabel: segMeta.label,
            attendanceStatus: 'registered',
            deductedPoints: 0,
            disciplineLogId: null,
            markedByName: null,
            markedAt: null,
            appliedDate: todayDate,
            transferredFromId: null,
            transferredFromName: null,
            transferredToTeamName: null,
            transferredAt: null,
            createdAt: new Date().toISOString(),
          });
          writeLocal(db);
        } else {
          await getPool().query(
            `INSERT INTO broadcast_participations
             (broadcast_id, broadcast_title, broadcast_air_date, student_id, student_name, student_code, student_unit, segment_key, segment_label, attendance_status, deducted_points, discipline_log_id, marked_by_name, marked_at, applied_date)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'registered',0,NULL,NULL,NULL,$10)`,
            [
              created.id,
              created.title,
              created.airDate,
              memberUser.id,
              memberUser.fullName,
              memberUser.memberCode,
              memberUser.unit,
              segMeta.key,
              segMeta.label,
              todayDate,
            ]
          );
        }
        assignedCount += 1;
      };

      for (const m of eligibleMembers) {
        if (assignedStudents.has(m.userId)) continue;
        if (validSegmentKeys.has(m.roleKey) && !usedSegments.has(m.roleKey)) {
          await enqueueMember(userById.get(m.userId), m.roleKey);
        }
      }
      for (const m of eligibleMembers) {
        if (assignedStudents.has(m.userId) || m.roleKey === 'backup') continue;
        const openSeg = BROADCAST_SEGMENT_OPTIONS.find((s) => !usedSegments.has(s.key));
        if (!openSeg) break;
        await enqueueMember(userById.get(m.userId), openSeg.key);
      }
    }

    await recordAuditLog(req.user, {
      category: 'broadcasts',
      action: 'broadcast.create',
      actionLabel: targetTeam ? 'إنشاء إذاعة وتكليف فريق' : 'إنشاء إذاعة مدرسية',
      targetType: 'broadcast',
      targetId: created.id,
      targetName: created.title,
      details: `${targetTeam ? `الفريق: ${targetTeam.name} · ` : ''}الحالة: ${created.status}${assignedCount > 0 ? ` · تم توزيع ${assignedCount} فقرة` : ''}`,
    });

    res.status(201).json({ broadcast: created, assignedCount });
  } catch (e) {
    console.error('Create broadcast error:', e);
    res.status(500).json({ error: 'تعذر حفظ الإذاعة' });
  }
});

app.patch('/api/broadcasts/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const user = req.user;
    const id = Number(req.params.id);
    const { title, department, airDate, airTime, theme, presenters, teamId, teamName, status, officerChecked, reviewNote, segments } = req.body || {};

    const hasFullBroadcastPerm = hasPerm(user, 'manage_broadcasts');
    const isAttendanceOnlyUpdate =
      hasPerm(user, 'manage_broadcast_attendance') &&
      title === undefined &&
      department === undefined &&
      airDate === undefined &&
      airTime === undefined &&
      theme === undefined &&
      presenters === undefined &&
      teamId === undefined &&
      teamName === undefined &&
      segments === undefined &&
      (status === undefined || status === 'aired' || status === 'not_executed');

    if (!hasFullBroadcastPerm && !isAttendanceOnlyUpdate) {
      return res.status(403).json({ error: 'ليس لديك صلاحية تعديل الإذاعة' });
    }

    if (status !== undefined && !ALLOWED_BROADCAST_STATUSES.includes(status)) {
      return res.status(400).json({ error: 'حالة الإذاعة غير صالحة' });
    }
    const effectiveReviewNote =
      reviewNote !== undefined
        ? String(reviewNote).trim()
        : status === 'not_executed'
          ? 'تم تحديدها يدوياً كإذاعة لم يتم تنفيذها'
          : undefined;

    if (!isNeon) {
      const db = readLocal();
      const item = db.broadcasts.find((b) => b.id === id);
      if (!item) return res.status(404).json({ error: 'الإذاعة غير موجودة' });
      if (title !== undefined) item.title = String(title).trim();
      if (department !== undefined) item.department = String(department).trim() || 'النشاط الطلابي';
      if (airDate !== undefined) item.airDate = airDate;
      if (airTime !== undefined) item.airTime = airTime;
      if (theme !== undefined) item.theme = String(theme).trim();
      if (presenters !== undefined) item.presenters = String(presenters).trim();
      if (teamId !== undefined) item.teamId = teamId !== null && Number(teamId) > 0 ? Number(teamId) : null;
      if (teamName !== undefined) item.teamName = String(teamName || '').trim();
      if (status !== undefined) item.status = status;
      if (officerChecked !== undefined) item.officerChecked = Boolean(officerChecked);
      if (effectiveReviewNote !== undefined) item.reviewNote = effectiveReviewNote;
      if (segments && typeof segments === 'object') {
        item.segments = { ...(item.segments || {}), ...segments };
      }
      writeLocal(db);
      await recordAuditLog(user, {
        category: 'broadcasts',
        action: 'broadcast.update',
        actionLabel: 'تعديل أو تغيير حالة إذاعة',
        targetType: 'broadcast',
        targetId: item.id,
        targetName: item.title,
        details: status !== undefined ? `الحالة الجديدة: ${item.status}` : 'تحديث فقرات أو بيانات الإذاعة',
      });
      return res.json({ broadcast: item });
    }
    const prevR = await getPool().query('SELECT segments FROM broadcasts WHERE id=$1', [id]);
    if (prevR.rowCount === 0) return res.status(404).json({ error: 'الإذاعة غير موجودة' });
    const mergedSegs = segments && typeof segments === 'object'
      ? { ...(prevR.rows[0].segments || {}), ...segments }
      : null;

    const r = await getPool().query(
      `UPDATE broadcasts SET
        title = COALESCE($1, title),
        department = COALESCE($2, department),
        air_date = COALESCE($3, air_date),
        air_time = COALESCE($4, air_time),
        theme = COALESCE($5, theme),
        presenters = COALESCE($6, presenters),
        team_id = CASE WHEN $7 THEN $8 ELSE team_id END,
        team_name = COALESCE($9, team_name),
        status = COALESCE($10, status),
        officer_checked = COALESCE($11, officer_checked),
        review_note = COALESCE($12, review_note),
        segments = COALESCE($13::jsonb, segments)
       WHERE id=$14 RETURNING *`,
      [
        title !== undefined ? String(title).trim() : null,
        department !== undefined ? (String(department).trim() || 'النشاط الطلابي') : null,
        airDate ?? null,
        airTime ?? null,
        theme !== undefined ? String(theme).trim() : null,
        presenters !== undefined ? String(presenters).trim() : null,
        teamId !== undefined,
        teamId !== null && Number(teamId) > 0 ? Number(teamId) : null,
        teamName !== undefined ? String(teamName || '').trim() : null,
        status ?? null,
        officerChecked !== undefined ? Boolean(officerChecked) : null,
        effectiveReviewNote ?? null,
        mergedSegs ? JSON.stringify(mergedSegs) : null,
        id,
      ]
    );
    const updatedBroadcast = mapBroadcast(r.rows[0]);
    await recordAuditLog(user, {
      category: 'broadcasts',
      action: 'broadcast.update',
      actionLabel: 'تعديل أو تغيير حالة إذاعة',
      targetType: 'broadcast',
      targetId: updatedBroadcast.id,
      targetName: updatedBroadcast.title,
      details: status !== undefined ? `الحالة الجديدة: ${updatedBroadcast.status}` : 'تحديث فقرات أو بيانات الإذاعة',
    });
    res.json({ broadcast: updatedBroadcast });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث الإذاعة' });
  }
});

app.delete('/api/broadcasts/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_broadcasts')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف الإذاعة' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const target = (db.broadcasts || []).find((b) => b.id === id);
      db.broadcasts = db.broadcasts.filter((b) => b.id !== id);
      db.broadcastParticipations = (db.broadcastParticipations || []).filter((p) => p.broadcastId !== id);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'broadcasts',
        action: 'broadcast.delete',
        actionLabel: 'حذف إذاعة مدرسية',
        targetType: 'broadcast',
        targetId: id,
        targetName: target ? target.title : `إذاعة #${id}`,
        details: target ? `تاريخها: ${target.airDate}` : 'تم حذف الإذاعة',
      });
      return res.json({ ok: true });
    }
    const existing = await getPool().query('SELECT title, air_date FROM broadcasts WHERE id=$1 LIMIT 1', [id]);
    await getPool().query('DELETE FROM broadcasts WHERE id=$1', [id]);
    await getPool().query('DELETE FROM broadcast_participations WHERE broadcast_id=$1', [id]);
    await recordAuditLog(req.user, {
      category: 'broadcasts',
      action: 'broadcast.delete',
      actionLabel: 'حذف إذاعة مدرسية',
      targetType: 'broadcast',
      targetId: id,
      targetName: existing.rows[0] ? existing.rows[0].title : `إذاعة #${id}`,
      details: existing.rows[0] ? `تاريخها: ${existing.rows[0].air_date}` : 'تم حذف الإذاعة',
    });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف الإذاعة' });
  }
});

app.get('/api/broadcast-participations', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const user = req.user;
    let allBroadcasts = [];
    let allParticipations = [];
    if (!isNeon) {
      const db = readLocal();
      allBroadcasts = db.broadcasts || [];
      allParticipations = db.broadcastParticipations || [];
    } else {
      const p = getPool();
      const [bRes, pRes] = await Promise.all([
        p.query('SELECT * FROM broadcasts ORDER BY id DESC'),
        p.query('SELECT * FROM broadcast_participations ORDER BY id DESC'),
      ]);
      allBroadcasts = bRes.rows.map(mapBroadcast);
      allParticipations = pRes.rows.map(mapBroadcastParticipation);
    }

    const sysSettings = await getSystemSettingsSafe();
    const { upcomingBroadcasts, eligibility } = evaluateBroadcastParticipationState(
      user,
      allBroadcasts,
      allParticipations,
      sysSettings
    );
    const canManage =
      hasPerm(user, 'manage_broadcasts') ||
      hasPerm(user, 'manage_broadcast_teams') ||
      hasPerm(user, 'manage_broadcast_attendance') ||
      hasPerm(user, 'manage_discipline') ||
      hasPerm(user, 'manage_reports') ||
      hasPerm(user, 'view_monitoring');
    const participations = canManage
      ? allParticipations
      : allParticipations.filter((item) => item.studentId === user.id);
    const myBroadcastIds = new Set(
      allParticipations.filter((item) => item.studentId === user.id).map((item) => item.broadcastId)
    );
    const assignedBroadcasts = allBroadcasts
      .filter((b) => myBroadcastIds.has(b.id))
      .sort((a, b) => b.id - a.id);

    res.json({ upcomingBroadcasts, participations, assignedBroadcasts, eligibility });
  } catch {
    res.status(500).json({ error: 'تعذر جلب بيانات المشاركة في الإذاعة' });
  }
});

app.post('/api/broadcast-participations', requireAuth, async (_req, res) => {
  return res.status(403).json({
    error: 'تم إيقاف التقديم الذاتي للإذاعة؛ يتم توزيع الفقرات عبر فرق الإذاعة المدرسية فقط',
  });
});

app.patch('/api/broadcast-participations/:id/attendance', requireAuth, async (req, res) => {
  try {
    const actor = req.user;
    if (
      !hasPerm(actor, 'manage_broadcast_attendance') &&
      !hasPerm(actor, 'manage_broadcasts') &&
      !hasPerm(actor, 'manage_discipline')
    ) {
      return res.status(403).json({ error: 'ليس لديك صلاحية تسجيل حضور وغياب الإذاعة' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const { attendanceStatus } = req.body || {};
    if (attendanceStatus !== 'attended' && attendanceStatus !== 'absent' && attendanceStatus !== 'registered') {
      return res.status(400).json({ error: 'حالة الحضور غير صالحة' });
    }

    const todayDate = getRiyadhTodayDate();
    const nowIso = new Date().toISOString();
    const sysSettings = await getSystemSettingsSafe();
    const absencePenalty = sysSettings.broadcastAbsencePenalty;

    if (!isNeon) {
      const db = readLocal();
      const idx = (db.broadcastParticipations || []).findIndex((item) => item.id === id);
      if (idx === -1) return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
      const prev = db.broadcastParticipations[idx];
      let deductedPoints = Number(prev.deductedPoints || 0);
      let disciplineLogId = prev.disciplineLogId || null;

      if (attendanceStatus === 'absent' && deductedPoints === 0) {
        deductedPoints = absencePenalty;
        db.counters.discipline = (db.counters.discipline || 0) + 1;
        const logItem = {
          id: db.counters.discipline,
          userId: prev.studentId,
          userName: prev.studentName,
          userCode: prev.studentCode,
          unit: prev.studentUnit,
          category: 'violation',
          pointsDelta: -absencePenalty,
          note: `عدم الحضور لتقديم فقرة (${prev.segmentLabel}) في إذاعة «${prev.broadcastTitle}»`,
          recordedById: actor.id,
          recordedByName: actor.fullName,
          logDate: todayDate,
          createdAt: nowIso,
        };
        db.disciplineLogs.unshift(logItem);
        disciplineLogId = logItem.id;
        const u = db.users.find((x) => x.id === prev.studentId);
        if (u) u.points = Math.max(0, Number(u.points || 0) - absencePenalty);
      } else if (attendanceStatus !== 'absent' && deductedPoints > 0) {
        const refund = deductedPoints;
        if (disciplineLogId) {
          db.disciplineLogs = db.disciplineLogs.filter((l) => l.id !== disciplineLogId);
        }
        const u = db.users.find((x) => x.id === prev.studentId);
        if (u) u.points = Math.max(0, Number(u.points || 0) + refund);
        deductedPoints = 0;
        disciplineLogId = null;
      }

      db.broadcastParticipations[idx] = {
        ...prev,
        attendanceStatus,
        deductedPoints,
        disciplineLogId,
        markedByName: attendanceStatus === 'registered' ? null : actor.fullName,
        markedAt: attendanceStatus === 'registered' ? null : nowIso,
      };
      writeLocal(db);
      if (attendanceStatus === 'absent' || Number(prev.deductedPoints || 0) > 0) {
        await recordAuditLog(actor, {
          category: 'points',
          action: 'broadcast.attendance',
          actionLabel: attendanceStatus === 'absent' ? 'خصم غياب عن الإذاعة' : 'إلغاء خصم غياب الإذاعة',
          targetType: 'user',
          targetId: prev.studentId,
          targetName: prev.studentName,
          details: `فقرة ${prev.segmentLabel} — ${prev.broadcastTitle} (${attendanceStatus === 'absent' ? `-${absencePenalty}` : `+${Number(prev.deductedPoints || 0)} استرجاع`})`,
        });
      }
      return res.json({ participation: db.broadcastParticipations[idx] });
    }

    const p = getPool();
    const existingRes = await p.query('SELECT * FROM broadcast_participations WHERE id=$1', [id]);
    if (existingRes.rowCount === 0) return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
    const prev = mapBroadcastParticipation(existingRes.rows[0]);
    let deductedPoints = prev.deductedPoints;
    let disciplineLogId = prev.disciplineLogId;

    if (attendanceStatus === 'absent' && deductedPoints === 0) {
      deductedPoints = absencePenalty;
      const logRes = await p.query(
        `INSERT INTO discipline_logs (user_id, user_name, user_code, unit, category, points_delta, note, recorded_by_id, recorded_by_name, log_date)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
        [
          prev.studentId,
          prev.studentName,
          prev.studentCode,
          prev.studentUnit,
          'violation',
          -absencePenalty,
          `عدم الحضور لتقديم فقرة (${prev.segmentLabel}) في إذاعة «${prev.broadcastTitle}»`,
          actor.id,
          actor.fullName,
          todayDate,
        ]
      );
      disciplineLogId = Number(logRes.rows[0].id);
      await p.query('UPDATE users SET points = GREATEST(0, points - $1) WHERE id=$2', [
        absencePenalty,
        prev.studentId,
      ]);
      invalidateUserCache(prev.studentId, 'activity');
    } else if (attendanceStatus !== 'absent' && deductedPoints > 0) {
      const refund = deductedPoints;
      if (disciplineLogId) {
        await p.query('DELETE FROM discipline_logs WHERE id=$1', [disciplineLogId]);
      }
      await p.query('UPDATE users SET points = GREATEST(0, points + $1) WHERE id=$2', [
        refund,
        prev.studentId,
      ]);
      invalidateUserCache(prev.studentId, 'activity');
      deductedPoints = 0;
      disciplineLogId = null;
    }

    const updRes = await p.query(
      `UPDATE broadcast_participations
       SET attendance_status=$1, deducted_points=$2, discipline_log_id=$3, marked_by_name=$4, marked_at=$5
       WHERE id=$6 RETURNING *`,
      [
        attendanceStatus,
        deductedPoints,
        disciplineLogId,
        attendanceStatus === 'registered' ? null : actor.fullName,
        attendanceStatus === 'registered' ? null : nowIso,
        id,
      ]
    );
    const updatedPart = mapBroadcastParticipation(updRes.rows[0]);
    if (attendanceStatus === 'absent' || prev.deductedPoints > 0) {
      await recordAuditLog(actor, {
        category: 'points',
        action: 'broadcast.attendance',
        actionLabel: attendanceStatus === 'absent' ? 'خصم غياب عن الإذاعة' : 'إلغاء خصم غياب الإذاعة',
        targetType: 'user',
        targetId: prev.studentId,
        targetName: prev.studentName,
        details: `فقرة ${prev.segmentLabel} — ${prev.broadcastTitle} (${attendanceStatus === 'absent' ? `-${absencePenalty}` : `+${prev.deductedPoints} استرجاع`})`,
      });
    }
    res.json({ participation: updatedPart });
  } catch {
    res.status(500).json({ error: 'تعذر حفظ حالة حضور الإذاعة' });
  }
});

app.post('/api/broadcast-participations/:id/excuse', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'معرّف المشاركة غير صالح' });
    }
    const allowManageOverride =
      hasPerm(actor, 'manage_broadcast_attendance') ||
      hasPerm(actor, 'manage_broadcast_teams') ||
      hasPerm(actor, 'manage_broadcasts');
    const sysSettings = await getSystemSettingsSafe();
    const todayDate = getRiyadhTodayDate();
    const teams = await listBroadcastTeamsSafe();

    let allUsers = [];
    let allBroadcasts = [];
    let allParticipations = [];
    if (!isNeon) {
      const db = readLocal();
      allUsers = db.users || [];
      allBroadcasts = db.broadcasts || [];
      allParticipations = db.broadcastParticipations || [];
    } else {
      const p = getPool();
      const [uRes, bRes, pRes] = await Promise.all([
        p.query('SELECT * FROM users ORDER BY id ASC'),
        p.query('SELECT * FROM broadcasts ORDER BY id DESC'),
        p.query('SELECT * FROM broadcast_participations ORDER BY id DESC'),
      ]);
      allUsers = uRes.rows.map(mapUser);
      allBroadcasts = bRes.rows.map(mapBroadcast);
      allParticipations = pRes.rows.map(mapBroadcastParticipation);
    }

    const usersById = new Map(allUsers.map((u) => [u.id, u]));
    const prev = allParticipations.find((p) => p.id === id);
    if (!prev) {
      return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
    }
    if (prev.studentId !== actor.id && !allowManageOverride) {
      return res.status(403).json({ error: 'يمكنك الاعتذار عن مشاركتك الشخصية فقط' });
    }
    const broadcast = allBroadcasts.find((b) => b.id === prev.broadcastId) || null;
    if (broadcast && broadcast.status === 'aired') {
      return res.status(400).json({ error: 'هذه الإذاعة تم تنفيذها وبثها بالفعل ولا يمكن الاعتذار عنها' });
    }
    if (prev.attendanceStatus !== 'registered') {
      return res.status(400).json({ error: 'تم تسجيل حالة الحضور لهذه الفقرة مسبقاً ولا يمكن تحويلها' });
    }
    if (teams.length < 2) {
      return res.status(400).json({
        error: 'لا توجد مجموعة إذاعة تالية لنقل المهمة إليها (يجب وجود فريقين إذاعيين على الأقل)',
      });
    }

    const sortedTeams = [...teams].sort((a, b) => a.id - b.id);
    let sourceIdx = -1;
    if (broadcast?.teamId) {
      sourceIdx = sortedTeams.findIndex(
        (t) => t.id === broadcast.teamId && (t.members || []).some((m) => m.userId === prev.studentId)
      );
    }
    if (sourceIdx === -1) {
      sourceIdx = sortedTeams.findIndex((t) => (t.members || []).some((m) => m.userId === prev.studentId));
    }
    if (sourceIdx === -1 && broadcast?.teamId) {
      sourceIdx = sortedTeams.findIndex((t) => t.id === broadcast.teamId);
    }

    const bookedIds = new Set(
      allParticipations.filter((p) => p.broadcastId === prev.broadcastId).map((p) => p.studentId)
    );

    let chosenUser = null;
    let chosenTeam = null;
    const total = sortedTeams.length;
    const offsets =
      sourceIdx >= 0
        ? Array.from({ length: total - 1 }, (_, i) => (sourceIdx + 1 + i) % total)
        : Array.from({ length: total }, (_, i) => i);

    const isCandidateEligible = (m) => {
      const u = usersById.get(m.userId);
      if (!u || !u.isActive || u.unit === 'exempt' || isMgmt(u.role, sysSettings)) return null;
      if (u.id === prev.studentId || u.id === prev.transferredFromId || bookedIds.has(u.id)) return null;
      return u;
    };

    for (const tIdx of offsets) {
      const candidateTeam = sortedTeams[tIdx];
      const exactMatches = (candidateTeam.members || [])
        .map((m, order) => {
          if (m.roleKey !== prev.segmentKey) return null;
          const u = isCandidateEligible(m);
          return u ? { u, order } : null;
        })
        .filter(Boolean)
        .sort((a, b) => a.order - b.order);

      if (exactMatches.length > 0) {
        chosenUser = exactMatches[0].u;
        chosenTeam = candidateTeam;
        break;
      }
    }

    if (!chosenUser || !chosenTeam) {
      for (const tIdx of offsets) {
        const candidateTeam = sortedTeams[tIdx];
        const ranked = (candidateTeam.members || [])
          .map((m, order) => {
            const u = isCandidateEligible(m);
            if (!u) return null;
            const rank = m.roleKey === 'backup' ? 1 : m.roleKey === 'presenter' ? 2 : 3;
            return { u, rank, order };
          })
          .filter(Boolean)
          .sort((a, b) => a.rank - b.rank || a.order - b.order);

        if (ranked.length > 0) {
          chosenUser = ranked[0].u;
          chosenTeam = candidateTeam;
          break;
        }
      }
    }

    if (!chosenUser || !chosenTeam) {
      return res.status(400).json({
        error: 'لا يوجد طالب متاح لقائل هذه الفقرة في الفرق التالية (جميع الأعضاء إما موقوفون أو مشاركون أو اعتذروا بالفعل)',
      });
    }

    const nowIso = new Date().toISOString();
    const prevStudentName = prev.studentName;
    let updatedPart;

    if (!isNeon) {
      const db = readLocal();
      const idx = (db.broadcastParticipations || []).findIndex((p) => p.id === id);
      if (idx === -1) return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
      updatedPart = {
        ...db.broadcastParticipations[idx],
        studentId: chosenUser.id,
        studentName: chosenUser.fullName,
        studentCode: chosenUser.memberCode,
        studentUnit: chosenUser.unit,
        appliedDate: todayDate,
        transferredFromId: prev.studentId,
        transferredFromName: prevStudentName,
        transferredToTeamName: chosenTeam.name,
        transferredAt: nowIso,
      };
      db.broadcastParticipations[idx] = updatedPart;
      if (broadcast) {
        const bIdx = (db.broadcasts || []).findIndex((b) => b.id === broadcast.id);
        if (bIdx !== -1) {
          const curPresenters = db.broadcasts[bIdx].presenters || '';
          if (curPresenters.includes(prevStudentName)) {
            db.broadcasts[bIdx].presenters = curPresenters.split(prevStudentName).join(chosenUser.fullName);
          } else if (curPresenters.trim()) {
            db.broadcasts[bIdx].presenters = `${curPresenters} · ${prev.segmentLabel}: ${chosenUser.fullName}`;
          } else {
            db.broadcasts[bIdx].presenters = `${prev.segmentLabel}: ${chosenUser.fullName}`;
          }
        }
      }
      writeLocal(db);
    } else {
      const p = getPool();
      const updRes = await p.query(
        `UPDATE broadcast_participations
         SET student_id=$1, student_name=$2, student_code=$3, student_unit=$4, applied_date=$5,
             transferred_from_id=$6, transferred_from_name=$7, transferred_to_team_name=$8, transferred_at=$9
         WHERE id=$10 RETURNING *`,
        [
          chosenUser.id,
          chosenUser.fullName,
          chosenUser.memberCode,
          chosenUser.unit,
          todayDate,
          prev.studentId,
          prevStudentName,
          chosenTeam.name,
          nowIso,
          id,
        ]
      );
      if (updRes.rowCount === 0) return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
      updatedPart = mapBroadcastParticipation(updRes.rows[0]);
      if (broadcast) {
        const curPresenters = broadcast.presenters || '';
        const nextPresenters = curPresenters.includes(prevStudentName)
          ? curPresenters.split(prevStudentName).join(chosenUser.fullName)
          : curPresenters.trim()
            ? `${curPresenters} · ${prev.segmentLabel}: ${chosenUser.fullName}`
            : `${prev.segmentLabel}: ${chosenUser.fullName}`;
        await p.query('UPDATE broadcasts SET presenters = $1 WHERE id = $2', [nextPresenters, broadcast.id]);
      }
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast.excuse_transfer',
      actionLabel: 'تحويل مهمة إذاعة تلقائياً للمجموعة التالية',
      targetType: 'user',
      targetId: chosenUser.id,
      targetName: chosenUser.fullName,
      details: `الإذاعة: ${updatedPart.broadcastTitle} · الفقرة: ${updatedPart.segmentLabel} · من: ${prevStudentName} -> إلى: ${chosenUser.fullName} (${chosenTeam.name})`,
    });

    res.json({
      participation: updatedPart,
      replacementUser: {
        id: chosenUser.id,
        fullName: chosenUser.fullName,
        memberCode: chosenUser.memberCode,
      },
      nextTeamName: chosenTeam.name,
      previousStudentName: prevStudentName,
      message: `تم نقل فقرة «${updatedPart.segmentLabel}» تلقائياً إلى ${chosenUser.fullName} (${chosenTeam.name})`,
    });
  } catch (e) {
    console.error('Excuse broadcast transfer error:', e);
    res.status(500).json({ error: 'تعذر تحويل المهمة الإذاعية' });
  }
});

app.delete('/api/broadcast-participations/:id', requireAuth, async (req, res) => {
  try {
    const actor = req.user;
    if (
      !hasPerm(actor, 'manage_broadcast_attendance') &&
      !hasPerm(actor, 'manage_broadcast_teams') &&
      !hasPerm(actor, 'manage_broadcasts')
    ) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف مشاركة الإذاعة' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const target = (db.broadcastParticipations || []).find((p) => p.id === id);
      if (!target) return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
      if (Number(target.deductedPoints || 0) > 0) {
        if (target.disciplineLogId) {
          db.disciplineLogs = db.disciplineLogs.filter((l) => l.id !== target.disciplineLogId);
        }
        const u = db.users.find((x) => x.id === target.studentId);
        if (u) u.points = Math.max(0, Number(u.points || 0) + Number(target.deductedPoints || 0));
      }
      db.broadcastParticipations = (db.broadcastParticipations || []).filter((p) => p.id !== id);
      writeLocal(db);
      return res.json({ ok: true });
    }
    const p = getPool();
    const existingRes = await p.query('SELECT * FROM broadcast_participations WHERE id=$1', [id]);
    if (existingRes.rowCount === 0) return res.status(404).json({ error: 'سجل المشاركة غير موجود' });
    const target = mapBroadcastParticipation(existingRes.rows[0]);
    if (target.deductedPoints > 0) {
      if (target.disciplineLogId) {
        await p.query('DELETE FROM discipline_logs WHERE id=$1', [target.disciplineLogId]);
      }
      await p.query('UPDATE users SET points = GREATEST(0, points + $1) WHERE id=$2', [
        target.deductedPoints,
        target.studentId,
      ]);
      invalidateUserCache(target.studentId, 'activity');
    }
    await p.query('DELETE FROM broadcast_participations WHERE id=$1', [id]);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف سجل المشاركة' });
  }
});

app.get('/api/activities', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const unit = req.query.unit === 'activity_1' || req.query.unit === 'activity_2' ? req.query.unit : undefined;
    if (!isNeon) {
      const list = readLocal().activities;
      return res.json({ activities: unit ? list.filter((a) => a.unit === unit) : list });
    }
    const r = unit
      ? await getPool().query('SELECT * FROM activities WHERE unit=$1 ORDER BY event_date ASC, id DESC', [unit])
      : await getPool().query('SELECT * FROM activities ORDER BY event_date ASC, id DESC');
    res.json({ activities: r.rows.map(mapActivity) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب الأنشطة' });
  }
});

app.post('/api/activities', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_activities') && !isMgmt(req.user.role)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية إضافة البرامج والأنشطة' });
    }
    await ensureReady();
    const { title, unit, category, description, eventDate, eventTime, location, targetAudience, participantsCount } = req.body || {};
    if (!title || !unit || !eventDate) return res.status(400).json({ error: 'يرجى إكمال بيانات البرنامج' });
    const autoApprove = isMgmt(req.user.role);
    const status = autoApprove ? 'approved' : 'pending_approval';
    const safeTime = eventTime || '09:30';
    const safeLoc = location || 'المدرسة';
    const safeAud = targetAudience || 'جميع الطلاب';
    const safeCnt = Number(participantsCount || 0);
    const approvedBy = autoApprove ? req.user.fullName : null;

    if (!isNeon) {
      const db = readLocal();
      db.counters.activities += 1;
      const item = {
        id: db.counters.activities, title: title.trim(), unit, category: category || 'عام',
        description: description || '', eventDate, eventTime: safeTime,
        location: safeLoc, targetAudience: safeAud, status,
        officerReady: autoApprove, officerNote: '', createdById: req.user.id,
        createdByName: req.user.fullName, approvedByName: approvedBy,
        participantsCount: safeCnt, createdAt: new Date().toISOString(),
      };
      db.activities.unshift(item);
      writeLocal(db);
      return res.status(201).json({ activity: item });
    }
    const r = await getPool().query(
      `INSERT INTO activities (title, unit, category, description, event_date, event_time, location, target_audience, status, officer_ready, officer_note, created_by_id, created_by_name, approved_by_name, participants_count)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'',$11,$12,$13,$14) RETURNING *`,
      [title.trim(), unit, category || 'عام', description || '', eventDate, safeTime, safeLoc, safeAud, status, autoApprove, req.user.id, req.user.fullName, approvedBy, safeCnt]
    );
    res.status(201).json({ activity: mapActivity(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر إضافة البرنامج' });
  }
});

app.patch('/api/activities/:id', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    if (!isMgmt(user.role) && !hasPerm(user, 'manage_activities')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية تعديل هذا البرنامج' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const body = req.body || {};

    if (!isNeon) {
      const db = readLocal();
      const idx = db.activities.findIndex((a) => a.id === id);
      if (idx === -1) return res.status(404).json({ error: 'البرنامج غير موجود' });
      const item = { ...db.activities[idx] };
      if (body.title !== undefined) item.title = String(body.title).trim();
      if (body.category !== undefined) item.category = String(body.category).trim();
      if (body.description !== undefined) item.description = String(body.description).trim();
      if (body.eventDate !== undefined) item.eventDate = body.eventDate;
      if (body.eventTime !== undefined) item.eventTime = body.eventTime;
      if (body.location !== undefined) item.location = String(body.location).trim();
      if (body.targetAudience !== undefined) item.targetAudience = String(body.targetAudience).trim();
      if (body.status !== undefined) {
        item.status = body.status;
        if (body.status === 'approved') item.approvedByName = user.fullName;
      }
      if (body.officerReady !== undefined) item.officerReady = Boolean(body.officerReady);
      if (body.officerNote !== undefined) item.officerNote = String(body.officerNote).trim();
      if (body.participantsCount !== undefined) item.participantsCount = Number(body.participantsCount || 0);
      db.activities[idx] = item;
      writeLocal(db);
      await recordAuditLog(user, {
        category: 'broadcasts',
        action: 'activity.update',
        actionLabel: 'تعديل أو اعتماد برنامج نشاط',
        targetType: 'activity',
        targetId: item.id,
        targetName: item.title,
        details: body.status !== undefined ? `الحالة الجديدة: ${item.status}` : 'تحديث بيانات البرنامج',
      });
      return res.json({ activity: item });
    }

    const r = await getPool().query(
      `UPDATE activities SET
        title = COALESCE($1, title),
        category = COALESCE($2, category),
        description = COALESCE($3, description),
        event_date = COALESCE($4, event_date),
        event_time = COALESCE($5, event_time),
        location = COALESCE($6, location),
        target_audience = COALESCE($7, target_audience),
        status = COALESCE($8, status),
        officer_ready = COALESCE($9, officer_ready),
        officer_note = COALESCE($10, officer_note),
        approved_by_name = COALESCE($11, approved_by_name),
        participants_count = COALESCE($12, participants_count)
       WHERE id=$13 RETURNING *`,
      [
        body.title !== undefined ? String(body.title).trim() : null,
        body.category !== undefined ? String(body.category).trim() : null,
        body.description !== undefined ? String(body.description).trim() : null,
        body.eventDate ?? null,
        body.eventTime ?? null,
        body.location !== undefined ? String(body.location).trim() : null,
        body.targetAudience !== undefined ? String(body.targetAudience).trim() : null,
        body.status ?? null,
        body.officerReady !== undefined ? Boolean(body.officerReady) : null,
        body.officerNote !== undefined ? String(body.officerNote).trim() : null,
        body.status === 'approved' ? user.fullName : null,
        body.participantsCount !== undefined ? Number(body.participantsCount || 0) : null,
        id,
      ]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'البرنامج غير موجود' });
    const updatedActivity = mapActivity(r.rows[0]);
    await recordAuditLog(user, {
      category: 'broadcasts',
      action: 'activity.update',
      actionLabel: 'تعديل أو اعتماد برنامج نشاط',
      targetType: 'activity',
      targetId: updatedActivity.id,
      targetName: updatedActivity.title,
      details: body.status !== undefined ? `الحالة الجديدة: ${updatedActivity.status}` : 'تحديث بيانات البرنامج',
    });
    res.json({ activity: updatedActivity });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث البرنامج' });
  }
});

app.delete('/api/activities/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_activities')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف البرامج والأنشطة' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const target = db.activities.find((a) => a.id === id);
      db.activities = db.activities.filter((a) => a.id !== id);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'broadcasts',
        action: 'activity.delete',
        actionLabel: 'حذف برنامج نشاط',
        targetType: 'activity',
        targetId: id,
        targetName: target ? target.title : `برنامج #${id}`,
        details: target ? `القسم: ${target.unit}` : '',
      });
      return res.json({ ok: true });
    }
    const existing = await getPool().query('SELECT title, unit FROM activities WHERE id=$1 LIMIT 1', [id]);
    await getPool().query('DELETE FROM activities WHERE id=$1', [id]);
    await recordAuditLog(req.user, {
      category: 'broadcasts',
      action: 'activity.delete',
      actionLabel: 'حذف برنامج نشاط',
      targetType: 'activity',
      targetId: id,
      targetName: existing.rows[0] ? existing.rows[0].title : `برنامج #${id}`,
      details: existing.rows[0] ? `القسم: ${existing.rows[0].unit}` : '',
    });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف البرنامج' });
  }
});

app.get('/api/tasks', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const unit = req.query.unit ? String(req.query.unit) : undefined;
    if (!isNeon) {
      const list = readLocal().tasks || [];
      return res.json({ tasks: unit ? list.filter((t) => t.unit === unit) : list });
    }
    const r = unit
      ? await getPool().query('SELECT * FROM tasks WHERE unit=$1 ORDER BY id DESC', [unit])
      : await getPool().query('SELECT * FROM tasks ORDER BY id DESC');
    res.json({ tasks: r.rows.map(mapTask) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب المهام' });
  }
});

app.post('/api/tasks', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_activities')) {
      return res.status(403).json({ error: 'إسناد المهام يتطلب صلاحية إدارة الأنشطة والمهام' });
    }
    await ensureReady();
    const { title, unit, activityId, assignedToId, dueDate, priority, notes } = req.body || {};
    if (!title || !unit || !dueDate) return res.status(400).json({ error: 'يرجى كتابة عنوان المهمة والقسم وتاريخ التسليم' });
    let assignedToName = 'غير محدد';
    if (assignedToId) {
      const assignee = await findUserById(Number(assignedToId));
      if (assignee) assignedToName = assignee.fullName;
    }
    if (!isNeon) {
      const db = readLocal();
      db.counters.tasks = (db.counters.tasks || 0) + 1;
      db.tasks = db.tasks || [];
      const task = {
        id: db.counters.tasks,
        title: String(title).trim(),
        unit,
        activityId: activityId ?? null,
        assignedToId: assignedToId ? Number(assignedToId) : null,
        assignedToName,
        createdByName: req.user.fullName,
        dueDate,
        priority: priority || 'normal',
        status: 'pending',
        notes: String(notes || '').trim(),
        createdAt: new Date().toISOString(),
      };
      db.tasks.unshift(task);
      writeLocal(db);
      return res.status(201).json({ task });
    }
    const r = await getPool().query(
      `INSERT INTO tasks (title, unit, activity_id, assigned_to_id, assigned_to_name, created_by_name, due_date, priority, status, notes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9) RETURNING *`,
      [String(title).trim(), unit, activityId ?? null, assignedToId ? Number(assignedToId) : null, assignedToName, req.user.fullName, dueDate, priority || 'normal', String(notes || '').trim()]
    );
    res.status(201).json({ task: mapTask(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر إنشاء المهمة' });
  }
});

app.patch('/api/tasks/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const user = req.user;
    const id = Number(req.params.id);
    const { status, title, dueDate, priority, notes } = req.body || {};

    if (!isNeon) {
      const db = readLocal();
      const idx = (db.tasks || []).findIndex((t) => t.id === id);
      if (idx === -1) return res.status(404).json({ error: 'المهمة غير موجودة' });
      const existing = db.tasks[idx];
      if (!hasPerm(user, 'manage_activities')) {
        if (existing.assignedToId !== user.id && existing.unit !== user.unit) {
          return res.status(403).json({ error: 'هذه المهمة غير مسندة إليك' });
        }
        existing.status = status || existing.status;
      } else {
        if (status) existing.status = status;
        if (title) existing.title = String(title).trim();
        if (dueDate) existing.dueDate = dueDate;
        if (priority) existing.priority = priority;
        if (notes !== undefined) existing.notes = String(notes).trim();
      }
      writeLocal(db);
      return res.json({ task: existing });
    }

    const p = getPool();
    const curR = await p.query('SELECT * FROM tasks WHERE id=$1', [id]);
    if (curR.rowCount === 0) return res.status(404).json({ error: 'المهمة غير موجودة' });
    const existing = mapTask(curR.rows[0]);
    if (!hasPerm(user, 'manage_activities')) {
      if (existing.assignedToId !== user.id && existing.unit !== user.unit) {
        return res.status(403).json({ error: 'هذه المهمة غير مسندة إليك' });
      }
      const r = await p.query('UPDATE tasks SET status=$1 WHERE id=$2 RETURNING *', [status || existing.status, id]);
      return res.json({ task: mapTask(r.rows[0]) });
    }
    const r = await p.query(
      `UPDATE tasks SET
        status = COALESCE($1, status),
        title = COALESCE($2, title),
        due_date = COALESCE($3, due_date),
        priority = COALESCE($4, priority),
        notes = COALESCE($5, notes)
       WHERE id=$6 RETURNING *`,
      [status ?? null, title ? String(title).trim() : null, dueDate ?? null, priority ?? null, notes !== undefined ? String(notes).trim() : null, id]
    );
    res.json({ task: mapTask(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث المهمة' });
  }
});

app.delete('/api/tasks/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_activities')) {
      return res.status(403).json({ error: 'حذف المهام يتطلب صلاحية إدارة الأنشطة والمهام' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const before = (db.tasks || []).length;
      db.tasks = (db.tasks || []).filter((t) => t.id !== id);
      if (db.tasks.length === before) return res.status(404).json({ error: 'المهمة غير موجودة' });
      writeLocal(db);
      return res.json({ ok: true });
    }
    const r = await getPool().query('DELETE FROM tasks WHERE id=$1', [id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'المهمة غير موجودة' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف المهمة' });
  }
});

app.get('/api/discipline', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const u = req.user;
    const sysSettings = await getSystemSettingsSafe();
    if (isExemptUnit(u) || isBroadcastRestrictedMember(u, sysSettings)) {
      return res.json({ logs: [] });
    }
    const canSeeAll =
      hasPerm(u, 'manage_discipline') ||
      hasPerm(u, 'manage_reports') ||
      hasPerm(u, 'view_monitoring');
    if (!isNeon) {
      const db = readLocal();
      const restrictedIds = new Set(
        (db.users || [])
          .filter((x) => isExemptUnit(x) || isBroadcastRestrictedMember(x, sysSettings))
          .map((x) => x.id)
      );
      const logs = (db.disciplineLogs || []).filter((d) => !restrictedIds.has(d.userId));
      return res.json({ logs: canSeeAll ? logs : logs.filter((d) => d.userId === u.id) });
    }
    const p = getPool();
    const [r, uRes] = await Promise.all([
      canSeeAll
        ? p.query('SELECT * FROM discipline_logs ORDER BY id DESC')
        : p.query('SELECT * FROM discipline_logs WHERE user_id=$1 ORDER BY id DESC', [u.id]),
      p.query('SELECT id, role, unit FROM users'),
    ]);
    const restrictedIds = new Set(
      uRes.rows
        .filter((x) => isExemptUnit(x) || isBroadcastRestrictedMember(x, sysSettings))
        .map((x) => Number(x.id))
    );
    res.json({ logs: r.rows.map(mapDiscipline).filter((d) => !restrictedIds.has(d.userId)) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب سجلات الانضباط' });
  }
});

app.post('/api/discipline', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_discipline')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية تسجيل الانضباط والنقاط' });
    }
    await ensureReady();
    const { userId, category, pointsDelta, note, logDate: rawLogDate } = req.body || {};
    const [target, sysSettings] = await Promise.all([findUserById(userId), getSystemSettingsSafe()]);
    if (!target || !note) return res.status(400).json({ error: 'يرجى اختيار الطالب وكتابة الملاحظة' });
    if (isExemptUnit(target) || isBroadcastRestrictedMember(target, sysSettings)) {
      return res.status(403).json({ error: 'أفراد الإذاعة المدرسية وقسم المستثنى معفيون من النقاط ولا يمكن إضافة أو خصم نقاط لهم' });
    }
    const delta = Number(pointsDelta || 0);
    const logDate = String(rawLogDate || '').trim() || new Date().toISOString().slice(0, 10);

    if (!isNeon) {
      const db = readLocal();
      db.counters.discipline += 1;
      const item = {
        id: db.counters.discipline, userId: target.id, userName: target.fullName, userCode: target.memberCode,
        unit: target.unit, category: category || 'commendation', pointsDelta: delta, note: note.trim(),
        recordedById: req.user.id, recordedByName: req.user.fullName, logDate, createdAt: new Date().toISOString(),
      };
      db.disciplineLogs.unshift(item);
      const u = db.users.find((x) => x.id === target.id);
      if (u) u.points = Math.max(0, Number(u.points || 0) + delta);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'points',
        action: 'points.adjust',
        actionLabel: delta >= 0 ? 'منح نقاط لطالب' : 'خصم نقاط من طالب',
        targetType: 'user',
        targetId: target.id,
        targetName: target.fullName,
        details: `${delta >= 0 ? `+${delta}` : String(delta)} نقطة · ${note.trim()}`,
      });
      return res.status(201).json({ log: item });
    }
    const p = getPool();
    const r = await p.query(
      `INSERT INTO discipline_logs (user_id, user_name, user_code, unit, category, points_delta, note, recorded_by_id, recorded_by_name, log_date)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [target.id, target.fullName, target.memberCode, target.unit, category || 'commendation', delta, note.trim(), req.user.id, req.user.fullName, logDate]
    );
    await p.query('UPDATE users SET points = GREATEST(0, points + $1) WHERE id=$2', [delta, target.id]);
    invalidateUserCache(target.id, 'activity');
    const createdLog = mapDiscipline(r.rows[0]);
    await recordAuditLog(req.user, {
      category: 'points',
      action: 'points.adjust',
      actionLabel: delta >= 0 ? 'منح نقاط لطالب' : 'خصم نقاط من طالب',
      targetType: 'user',
      targetId: target.id,
      targetName: target.fullName,
      details: `${delta >= 0 ? `+${delta}` : String(delta)} نقطة · ${note.trim()}`,
    });
    res.status(201).json({ log: createdLog });
  } catch {
    res.status(500).json({ error: 'تعذر تسجيل الملاحظة' });
  }
});

app.delete('/api/discipline/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_discipline')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف سجلات الانضباط' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const target = db.disciplineLogs.find((l) => l.id === id);
      if (!target) return res.status(404).json({ error: 'السجل غير موجود' });
      const u = db.users.find((x) => x.id === target.userId);
      if (u) u.points = Math.max(0, Number(u.points || 0) - Number(target.pointsDelta || 0));
      db.disciplineLogs = db.disciplineLogs.filter((l) => l.id !== id);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'points',
        action: 'points.delete',
        actionLabel: 'حذف سجل نقاط وانضباط',
        targetType: 'user',
        targetId: target.userId,
        targetName: target.userName,
        details: `عكس ${target.pointsDelta >= 0 ? `+${target.pointsDelta}` : String(target.pointsDelta)} نقطة · ${target.note}`,
      });
      return res.json({ ok: true });
    }
    const p = getPool();
    const prev = await p.query('SELECT user_id, user_name, points_delta, note FROM discipline_logs WHERE id=$1', [id]);
    if (prev.rowCount === 0) return res.status(404).json({ error: 'السجل غير موجود' });
    await p.query('DELETE FROM discipline_logs WHERE id=$1', [id]);
    await p.query('UPDATE users SET points = GREATEST(0, points - $1) WHERE id=$2', [prev.rows[0].points_delta, prev.rows[0].user_id]);
    invalidateUserCache(prev.rows[0].user_id, 'activity');
    await recordAuditLog(req.user, {
      category: 'points',
      action: 'points.delete',
      actionLabel: 'حذف سجل نقاط وانضباط',
      targetType: 'user',
      targetId: Number(prev.rows[0].user_id),
      targetName: String(prev.rows[0].user_name || `طالب #${prev.rows[0].user_id}`),
      details: `عكس ${prev.rows[0].points_delta >= 0 ? `+${prev.rows[0].points_delta}` : String(prev.rows[0].points_delta)} نقطة · ${prev.rows[0].note || ''}`,
    });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف السجل' });
  }
});

app.get('/api/directives', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    if (!isNeon) {
      const key = getLocalDirectivesKey(branch);
      const list = readLocal()[key];
      return res.json({ directives: Array.isArray(list) ? list : [] });
    }
    const table = getPgDirectivesTable(branch);
    const r = await getPool().query(`SELECT * FROM ${table} ORDER BY id DESC`);
    res.json({ directives: r.rows.map(mapDirective) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب التوجيهات' });
  }
});

app.post('/api/directives', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'issue_directives')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية إصدار التوجيهات' });
    }
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const { title, content, targetUnit, priority } = req.body || {};
    if (!String(title || '').trim() || !String(content || '').trim()) {
      return res.status(400).json({ error: 'يرجى كتابة العنوان والنص' });
    }
    const safeUnit = targetUnit || 'all';
    const safePriority = priority === 'urgent' ? 'urgent' : 'normal';
    const ack = [req.user.id];
    if (!isNeon) {
      const db = readLocal();
      const key = getLocalDirectivesKey(branch);
      db.counters[key] = (db.counters[key] || 0) + 1;
      db[key] = Array.isArray(db[key]) ? db[key] : [];
      const item = {
        id: db.counters[key], title: String(title).trim(), content: String(content).trim(), targetUnit: safeUnit,
        priority: safePriority, issuedById: req.user.id, issuedByName: req.user.fullName,
        issuedByRole: req.user.role, acknowledgedByIds: ack, createdAt: new Date().toISOString(),
      };
      db[key].unshift(item);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'directives',
        action: 'directive.create',
        actionLabel: 'إصدار توجيه رسمي',
        targetType: 'directive',
        targetId: item.id,
        targetName: item.title,
        details: `الفئة: ${item.targetUnit} · الأولوية: ${item.priority}`,
      }, branch);
      return res.status(201).json({ directive: item });
    }
    const table = getPgDirectivesTable(branch);
    const r = await getPool().query(
      `INSERT INTO ${table} (title, content, target_unit, priority, issued_by_id, issued_by_name, issued_by_role, acknowledged_by_ids)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING *`,
      [String(title).trim(), String(content).trim(), safeUnit, safePriority, req.user.id, req.user.fullName, req.user.role, JSON.stringify(ack)]
    );
    const createdDir = mapDirective(r.rows[0]);
    await recordAuditLog(req.user, {
      category: 'directives',
      action: 'directive.create',
      actionLabel: 'إصدار توجيه رسمي',
      targetType: 'directive',
      targetId: createdDir.id,
      targetName: createdDir.title,
      details: `الفئة: ${createdDir.targetUnit} · الأولوية: ${createdDir.priority}`,
    }, branch);
    res.status(201).json({ directive: createdDir });
  } catch {
    res.status(500).json({ error: 'تعذر نشر التوجيه' });
  }
});

app.post('/api/directives/:id/ack', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const id = Number(req.params.id);
    const uid = req.user.id;
    if (!isNeon) {
      const db = readLocal();
      const key = getLocalDirectivesKey(branch);
      const list = Array.isArray(db[key]) ? db[key] : [];
      const dir = list.find((d) => d.id === id);
      if (!dir) return res.status(404).json({ error: 'التوجيه غير موجود' });
      dir.acknowledgedByIds = Array.isArray(dir.acknowledgedByIds) ? dir.acknowledgedByIds : [];
      if (!dir.acknowledgedByIds.includes(uid)) dir.acknowledgedByIds.push(uid);
      writeLocal(db);
      return res.json({ directive: dir });
    }
    const p = getPool();
    const table = getPgDirectivesTable(branch);
    const curR = await p.query(`SELECT * FROM ${table} WHERE id=$1`, [id]);
    if (curR.rowCount === 0) return res.status(404).json({ error: 'التوجيه غير موجود' });
    const mapped = mapDirective(curR.rows[0]);
    const nextAck = mapped.acknowledgedByIds.includes(uid) ? mapped.acknowledgedByIds : [...mapped.acknowledgedByIds, uid];
    const r = await p.query(`UPDATE ${table} SET acknowledged_by_ids=$1::jsonb WHERE id=$2 RETURNING *`, [JSON.stringify(nextAck), id]);
    res.json({ directive: mapDirective(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر تأكيد الاطلاع' });
  }
});

app.delete('/api/directives/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'issue_directives')) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف التوجيهات' });
    }
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const key = getLocalDirectivesKey(branch);
      const list = Array.isArray(db[key]) ? db[key] : [];
      const existing = list.find((d) => d.id === id);
      db[key] = list.filter((d) => d.id !== id);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'directives',
        action: 'directive.delete',
        actionLabel: 'حذف توجيه رسمي',
        targetType: 'directive',
        targetId: id,
        targetName: existing ? existing.title : `توجيه #${id}`,
        details: 'تم حذف التوجيه من السجل',
      }, branch);
      return res.json({ ok: true });
    }
    const table = getPgDirectivesTable(branch);
    const existing = await getPool().query(`SELECT title FROM ${table} WHERE id=$1 LIMIT 1`, [id]);
    await getPool().query(`DELETE FROM ${table} WHERE id=$1`, [id]);
    await recordAuditLog(req.user, {
      category: 'directives',
      action: 'directive.delete',
      actionLabel: 'حذف توجيه رسمي',
      targetType: 'directive',
      targetId: id,
      targetName: existing.rows[0] ? existing.rows[0].title : `توجيه #${id}`,
      details: 'تم حذف التوجيه من السجل',
    }, branch);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف التوجيه' });
  }
});

app.get('/api/reports', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_reports') && !hasPerm(req.user, 'view_monitoring')) {
      return res.status(403).json({ error: 'الاطلاع على تقارير البرامج يتطلب صلاحية إدارة التقارير أو المتابعة' });
    }
    await ensureReady();
    const reports = await listProgramReportsCached();
    res.json({ reports });
  } catch {
    res.status(500).json({ error: 'تعذر جلب تقارير البرامج' });
  }
});

app.post('/api/reports/generate', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_reports')) {
      return res.status(403).json({ error: 'إعداد تقارير البرامج يتطلب صلاحية إدارة التقارير والشواهد' });
    }
    const cleanTitle = String(req.body?.title || '').trim();
    if (!cleanTitle) return res.status(400).json({ error: 'يرجى كتابة عنوان البرنامج أولاً' });
    const cleanExec = String(req.body?.executors || req.user.fullName).trim();
    const safeType = normalizeReportType(req.body?.reportType);
    const generated = await generateProgramReportWithAI(cleanTitle, cleanExec, req.body?.executionDate, safeType);
    return res.json(generated);
  } catch {
    res.status(500).json({ error: 'تعذر توليد تفاصيل التقرير' });
  }
});

app.post('/api/reports', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_reports')) {
      return res.status(403).json({ error: 'إضافة تقارير البرامج تتطلب صلاحية إدارة التقارير والشواهد' });
    }
    await ensureReady();
    const {
      reportType, schoolName, departmentName, title, field, executors,
      participants, location, duration, executionDate, beneficiaries, beneficiariesCount,
      steps, objectives, images, teacherTitle, teacherName, supervisorTitle, supervisorName,
    } = req.body || {};
    const safeType = normalizeReportType(reportType);
    const limits = getReportTypeLimits(safeType);
    const cleanTitle = String(title || '').trim();
    const cleanExec = String(executors || '').trim();
    const cleanDate = String(executionDate || '').trim();
    if (!cleanTitle) {
      return res.status(400).json({ error: 'يرجى إدخال عنوان البرنامج' });
    }
    if (safeType !== 'evidence_appendix' && (!cleanExec || !cleanDate)) {
      return res.status(400).json({ error: 'يرجى إدخال عنوان البرنامج والمنفذين وتاريخ التنفيذ' });
    }
    const safeStepsInput = Array.isArray(steps) ? steps.map((s) => String(s).trim()).filter(Boolean) : [];
    const safeObjsInput = Array.isArray(objectives) ? objectives.map((o) => String(o).trim()).filter(Boolean) : [];
    const needAI = safeType !== 'evidence_appendix' && (!String(field || '').trim() || !safeStepsInput.length || !safeObjsInput.length);
    const aiData = needAI
      ? await generateProgramReportWithAI(cleanTitle, cleanExec, cleanDate, safeType)
      : buildFallbackReportContent(cleanTitle, cleanExec, safeType);

    const safeSteps = safeType === 'evidence_appendix' ? [] : (safeStepsInput.length ? safeStepsInput : aiData.steps).slice(0, limits.maxSteps);
    const safeObjs = safeType === 'evidence_appendix' ? [] : (safeObjsInput.length ? safeObjsInput : aiData.objectives).slice(0, limits.maxObjectives);
    const sysSettings = await getSystemSettingsSafe();
    const safeImgs = Array.isArray(images) ? images.map(String).filter((x) => x.startsWith('data:image/')).slice(0, limits.maxImages) : [];
    const safeSchool = String(schoolName || '').trim() || sysSettings.schoolName || 'مدرسة الحديبية المتوسطة';
    const safeDept = String(departmentName || '').trim() || sysSettings.defaultDepartmentName || 'النشاط الطلابي';
    const safeField = String(field || '').trim() || aiData.field;
    const safeBen = String(beneficiaries || '').trim() || aiData.beneficiaries;
    const safeCnt = String(beneficiariesCount || '').trim() || aiData.beneficiariesCount;
    const safeParticipants = String(participants || '').trim();
    const safeLocation = String(location || '').trim();
    const safeDuration = String(duration || '').trim();
    const safeTeacherTitle = String(teacherTitle || '').trim();
    const safeTeacher = String(teacherName || '').trim();
    const safeSupervisorTitle = String(supervisorTitle || '').trim();
    const safeSupervisor = String(supervisorName || '').trim();

    if (!isNeon) {
      const db = readLocal();
      db.counters.programReports = (db.counters.programReports || 0) + 1;
      db.programReports = db.programReports || [];
      const item = {
        id: db.counters.programReports, reportType: safeType, schoolName: safeSchool, departmentName: safeDept,
        title: cleanTitle, field: safeField, executors: cleanExec,
        participants: safeParticipants, location: safeLocation, duration: safeDuration,
        executionDate: cleanDate, beneficiaries: safeBen, beneficiariesCount: safeCnt,
        steps: safeSteps, objectives: safeObjs, images: safeImgs,
        teacherTitle: safeTeacherTitle, teacherName: safeTeacher, supervisorTitle: safeSupervisorTitle, supervisorName: safeSupervisor,
        createdById: req.user.id, createdByName: req.user.fullName, createdAt: new Date().toISOString(),
      };
      db.programReports.unshift(item);
      writeLocal(db);
      return res.status(201).json({ report: item });
    }

    const r = await getPool().query(
      `INSERT INTO program_reports
        (report_type, school_name, department_name, title, field, executors, participants, location, duration, execution_date, beneficiaries, beneficiaries_count, steps, objectives, images, teacher_title, teacher_name, supervisor_title, supervisor_name, created_by_id, created_by_name)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14::jsonb,$15::jsonb,$16,$17,$18,$19,$20,$21) RETURNING *`,
      [safeType, safeSchool, safeDept, cleanTitle, safeField, cleanExec, safeParticipants, safeLocation, safeDuration, cleanDate, safeBen, safeCnt, JSON.stringify(safeSteps), JSON.stringify(safeObjs), JSON.stringify(safeImgs), safeTeacherTitle, safeTeacher, safeSupervisorTitle, safeSupervisor, req.user.id, req.user.fullName]
    );
    invalidateReportsCache();
    res.status(201).json({ report: mapProgramReport(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر حفظ التقرير' });
  }
});

app.patch('/api/reports/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_reports')) {
      return res.status(403).json({ error: 'تعديل تقارير البرامج يتطلب صلاحية إدارة التقارير والشواهد' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const body = req.body || {};

    if (!isNeon) {
      const db = readLocal();
      db.programReports = db.programReports || [];
      const item = db.programReports.find((r) => r.id === id);
      if (!item) return res.status(404).json({ error: 'التقرير غير موجود' });
      const effectiveType = normalizeReportType(body.reportType !== undefined ? body.reportType : item.reportType);
      const limits = getReportTypeLimits(effectiveType);
      item.reportType = effectiveType;
      if (body.schoolName !== undefined) item.schoolName = String(body.schoolName).trim() || 'مدرسة الحديبية المتوسطة';
      if (body.departmentName !== undefined) item.departmentName = String(body.departmentName).trim() || 'النشاط الطلابي';
      if (body.title !== undefined && String(body.title).trim()) item.title = String(body.title).trim();
      if (body.field !== undefined) item.field = String(body.field).trim();
      if (body.executors !== undefined) item.executors = String(body.executors).trim();
      if (body.participants !== undefined) item.participants = String(body.participants).trim();
      if (body.location !== undefined) item.location = String(body.location).trim();
      if (body.duration !== undefined) item.duration = String(body.duration).trim();
      if (body.executionDate !== undefined) item.executionDate = String(body.executionDate).trim();
      if (body.beneficiaries !== undefined) item.beneficiaries = String(body.beneficiaries).trim();
      if (body.beneficiariesCount !== undefined) item.beneficiariesCount = String(body.beneficiariesCount).trim();
      if (body.teacherTitle !== undefined) item.teacherTitle = String(body.teacherTitle).trim();
      if (body.teacherName !== undefined) item.teacherName = String(body.teacherName).trim();
      if (body.supervisorTitle !== undefined) item.supervisorTitle = String(body.supervisorTitle).trim();
      if (body.supervisorName !== undefined) item.supervisorName = String(body.supervisorName).trim();
      if (Array.isArray(body.steps)) item.steps = effectiveType === 'evidence_appendix' ? [] : body.steps.map((s) => String(s).trim()).filter(Boolean).slice(0, limits.maxSteps);
      if (Array.isArray(body.objectives)) item.objectives = effectiveType === 'evidence_appendix' ? [] : body.objectives.map((o) => String(o).trim()).filter(Boolean).slice(0, limits.maxObjectives);
      if (Array.isArray(body.images)) item.images = body.images.map(String).filter((x) => x.startsWith('data:image/')).slice(0, limits.maxImages);
      writeLocal(db);
      return res.json({ report: item });
    }

    const existingR = await getPool().query('SELECT report_type FROM program_reports WHERE id=$1 LIMIT 1', [id]);
    if (existingR.rowCount === 0) return res.status(404).json({ error: 'التقرير غير موجود' });
    const effectiveType = normalizeReportType(body.reportType !== undefined ? body.reportType : existingR.rows[0].report_type);
    const limits = getReportTypeLimits(effectiveType);

    const r = await getPool().query(
      `UPDATE program_reports SET
        report_type = $1,
        school_name = COALESCE($2, school_name),
        department_name = COALESCE($3, department_name),
        title = COALESCE($4, title),
        field = COALESCE($5, field),
        executors = COALESCE($6, executors),
        participants = COALESCE($7, participants),
        location = COALESCE($8, location),
        duration = COALESCE($9, duration),
        execution_date = COALESCE($10, execution_date),
        beneficiaries = COALESCE($11, beneficiaries),
        beneficiaries_count = COALESCE($12, beneficiaries_count),
        steps = COALESCE($13::jsonb, steps),
        objectives = COALESCE($14::jsonb, objectives),
        images = COALESCE($15::jsonb, images),
        teacher_title = COALESCE($16, teacher_title),
        teacher_name = COALESCE($17, teacher_name),
        supervisor_title = COALESCE($18, supervisor_title),
        supervisor_name = COALESCE($19, supervisor_name)
       WHERE id=$20 RETURNING *`,
      [
        effectiveType,
        body.schoolName !== undefined ? (String(body.schoolName).trim() || 'مدرسة الحديبية المتوسطة') : null,
        body.departmentName !== undefined ? (String(body.departmentName).trim() || 'النشاط الطلابي') : null,
        body.title !== undefined && String(body.title).trim() ? String(body.title).trim() : null,
        body.field !== undefined ? String(body.field).trim() : null,
        body.executors !== undefined ? String(body.executors).trim() : null,
        body.participants !== undefined ? String(body.participants).trim() : null,
        body.location !== undefined ? String(body.location).trim() : null,
        body.duration !== undefined ? String(body.duration).trim() : null,
        body.executionDate !== undefined ? String(body.executionDate).trim() : null,
        body.beneficiaries !== undefined ? String(body.beneficiaries).trim() : null,
        body.beneficiariesCount !== undefined ? String(body.beneficiariesCount).trim() : null,
        Array.isArray(body.steps) ? JSON.stringify(effectiveType === 'evidence_appendix' ? [] : body.steps.map((s) => String(s).trim()).filter(Boolean).slice(0, limits.maxSteps)) : null,
        Array.isArray(body.objectives) ? JSON.stringify(effectiveType === 'evidence_appendix' ? [] : body.objectives.map((o) => String(o).trim()).filter(Boolean).slice(0, limits.maxObjectives)) : null,
        Array.isArray(body.images) ? JSON.stringify(body.images.map(String).filter((x) => x.startsWith('data:image/')).slice(0, limits.maxImages)) : null,
        body.teacherTitle !== undefined ? String(body.teacherTitle).trim() : null,
        body.teacherName !== undefined ? String(body.teacherName).trim() : null,
        body.supervisorTitle !== undefined ? String(body.supervisorTitle).trim() : null,
        body.supervisorName !== undefined ? String(body.supervisorName).trim() : null,
        id,
      ]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'التقرير غير موجود' });
    invalidateReportsCache();
    res.json({ report: mapProgramReport(r.rows[0]) });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث التقرير' });
  }
});

app.delete('/api/reports/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_reports')) {
      return res.status(403).json({ error: 'حذف تقارير البرامج يتطلب صلاحية إدارة التقارير والشواهد' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const existing = (db.programReports || []).find((r) => r.id === id);
      db.programReports = (db.programReports || []).filter((r) => r.id !== id);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'reports',
        action: 'report.delete',
        actionLabel: 'حذف تقرير برنامج',
        targetType: 'report',
        targetId: id,
        targetName: existing ? existing.title : `تقرير #${id}`,
        details: existing ? `تاريخ التنفيذ: ${existing.executionDate}` : '',
      });
      return res.json({ ok: true });
    }
    const existing = await getPool().query('SELECT title, execution_date FROM program_reports WHERE id=$1 LIMIT 1', [id]);
    await getPool().query('DELETE FROM program_reports WHERE id=$1', [id]);
    invalidateReportsCache();
    await recordAuditLog(req.user, {
      category: 'reports',
      action: 'report.delete',
      actionLabel: 'حذف تقرير برنامج',
      targetType: 'report',
      targetId: id,
      targetName: existing.rows[0] ? existing.rows[0].title : `تقرير #${id}`,
      details: existing.rows[0] ? `تاريخ التنفيذ: ${existing.rows[0].execution_date}` : '',
    });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف التقرير' });
  }
});

app.get('/api/certificates', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const viewer = req.user;
    const sysSettings = await getSystemSettingsSafe();
    const canManageCerts =
      hasPerm(viewer, 'manage_certificates') ||
      hasPerm(viewer, 'manage_reports') ||
      hasPerm(viewer, 'view_monitoring');
    if (!canManageCerts && (isExemptUnit(viewer) || isBroadcastRestrictedMember(viewer, sysSettings))) {
      return res.json({ certificates: [] });
    }
    if (!isNeon) {
      const list = readLocal().certificates || [];
      return res.json({
        certificates: canManageCerts ? list : list.filter((c) => c.studentId === viewer.id),
      });
    }
    const p = getPool();
    const r = canManageCerts
      ? await p.query('SELECT * FROM certificates ORDER BY id DESC')
      : await p.query('SELECT * FROM certificates WHERE student_id=$1 ORDER BY id DESC', [viewer.id]);
    res.json({ certificates: r.rows.map(mapCertificate) });
  } catch {
    res.status(500).json({ error: 'تعذر جلب الشهادات' });
  }
});

app.post('/api/certificates', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_certificates')) {
      return res.status(403).json({ error: 'إصدار الشهادات يتطلب صلاحية إصدار الشهادات والتكريم' });
    }
    await ensureReady();
    const u = req.user;
    const b = req.body || {};
    const recipientName = String(b.recipientName || '').trim();
    const reason = String(b.reason || '').trim();
    const issueDate = String(b.issueDate || '').trim();
    if (!recipientName || !reason || !issueDate) {
      return res.status(400).json({ error: 'يرجى إدخال اسم المكرّم ونص الشهادة وتاريخ الإصدار' });
    }
    const sysSettings = await getSystemSettingsSafe();
    const tpl = normalizeCertTemplate(b.templateStyle);
    const itemInput = {
      studentId: b.studentId ? Number(b.studentId) : null,
      recipientName,
      gradeOrTitle: String(b.gradeOrTitle || '').trim(),
      certificateType: String(b.certificateType || '').trim() || sysSettings.certificateTypes[0] || 'شهادة شكر وتقدير',
      reason,
      schoolName: String(b.schoolName || '').trim() || sysSettings.schoolName || 'مدرسة الحديبية المتوسطة',
      issuerTitle: String(b.issuerTitle || '').trim() || 'رائد النشاط',
      issuerName: String(b.issuerName || '').trim() || 'إبراهيم الغامدي',
      principalName: String(b.principalName || '').trim() || sysSettings.defaultPrincipalName || 'سراج الزهراني',
      issueDate,
      templateStyle: tpl,
      createdById: u.id,
      createdByName: u.fullName,
    };
    if (!isNeon) {
      const db = readLocal();
      db.counters = db.counters || {};
      db.counters.certificates = (db.counters.certificates || 0) + 1;
      db.certificates = db.certificates || [];
      const created = { id: db.counters.certificates, ...itemInput, createdAt: new Date().toISOString() };
      db.certificates.unshift(created);
      writeLocal(db);
      await recordAuditLog(u, {
        category: 'certificates',
        action: 'certificate.create',
        actionLabel: 'إصدار شهادة شكر وتكريم',
        targetType: 'certificate',
        targetId: created.id,
        targetName: created.recipientName,
        details: `${created.certificateType} · تاريخ الإصدار: ${created.issueDate}`,
      });
      return res.status(201).json({ certificate: created });
    }
    const r = await getPool().query(
      `INSERT INTO certificates (student_id, recipient_name, grade_or_title, certificate_type, reason, school_name, issuer_title, issuer_name, principal_name, issue_date, template_style, created_by_id, created_by_name)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
      [
        itemInput.studentId, itemInput.recipientName, itemInput.gradeOrTitle, itemInput.certificateType,
        itemInput.reason, itemInput.schoolName, itemInput.issuerTitle, itemInput.issuerName,
        itemInput.principalName, itemInput.issueDate, itemInput.templateStyle, itemInput.createdById, itemInput.createdByName,
      ]
    );
    const createdCert = mapCertificate(r.rows[0]);
    await recordAuditLog(u, {
      category: 'certificates',
      action: 'certificate.create',
      actionLabel: 'إصدار شهادة شكر وتكريم',
      targetType: 'certificate',
      targetId: createdCert.id,
      targetName: createdCert.recipientName,
      details: `${createdCert.certificateType} · تاريخ الإصدار: ${createdCert.issueDate}`,
    });
    res.status(201).json({ certificate: createdCert });
  } catch (e) {
    res.status(500).json({ error: e.message || 'تعذر إصدار الشهادة' });
  }
});

app.patch('/api/certificates/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_certificates')) {
      return res.status(403).json({ error: 'تعديل الشهادات يتطلب صلاحية إصدار الشهادات والتكريم' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const b = req.body || {};
    if (!isNeon) {
      const db = readLocal();
      const idx = (db.certificates || []).findIndex((c) => c.id === id);
      if (idx === -1) return res.status(404).json({ error: 'الشهادة غير موجودة' });
      const cur = db.certificates[idx];
      db.certificates[idx] = {
        ...cur,
        ...(b.studentId !== undefined ? { studentId: b.studentId ? Number(b.studentId) : null } : {}),
        ...(b.recipientName !== undefined && String(b.recipientName).trim() ? { recipientName: String(b.recipientName).trim() } : {}),
        ...(b.gradeOrTitle !== undefined ? { gradeOrTitle: String(b.gradeOrTitle).trim() } : {}),
        ...(b.certificateType !== undefined && String(b.certificateType).trim() ? { certificateType: String(b.certificateType).trim() } : {}),
        ...(b.reason !== undefined && String(b.reason).trim() ? { reason: String(b.reason).trim() } : {}),
        ...(b.schoolName !== undefined ? { schoolName: String(b.schoolName).trim() || 'مدرسة الحديبية المتوسطة' } : {}),
        ...(b.issuerTitle !== undefined ? { issuerTitle: String(b.issuerTitle).trim() || 'رئيس النشاط الطلابي' } : {}),
        ...(b.issuerName !== undefined ? { issuerName: String(b.issuerName).trim() } : {}),
        ...(b.principalName !== undefined ? { principalName: String(b.principalName).trim() } : {}),
        ...(b.issueDate !== undefined && String(b.issueDate).trim() ? { issueDate: String(b.issueDate).trim() } : {}),
        ...(b.templateStyle !== undefined ? { templateStyle: normalizeCertTemplate(b.templateStyle) } : {}),
      };
      writeLocal(db);
      const updated = db.certificates[idx];
      await recordAuditLog(req.user, {
        category: 'certificates',
        action: 'certificate.update',
        actionLabel: 'تعديل بيانات شهادة',
        targetType: 'certificate',
        targetId: updated.id,
        targetName: updated.recipientName,
        details: `${updated.certificateType} · ${updated.issueDate}`,
      });
      return res.json({ certificate: updated });
    }
    const p = getPool();
    const curRes = await p.query('SELECT * FROM certificates WHERE id=$1', [id]);
    if (curRes.rowCount === 0) return res.status(404).json({ error: 'الشهادة غير موجودة' });
    const cur = mapCertificate(curRes.rows[0]);
    const next = {
      ...cur,
      ...(b.studentId !== undefined ? { studentId: b.studentId ? Number(b.studentId) : null } : {}),
      ...(b.recipientName !== undefined && String(b.recipientName).trim() ? { recipientName: String(b.recipientName).trim() } : {}),
      ...(b.gradeOrTitle !== undefined ? { gradeOrTitle: String(b.gradeOrTitle).trim() } : {}),
      ...(b.certificateType !== undefined && String(b.certificateType).trim() ? { certificateType: String(b.certificateType).trim() } : {}),
      ...(b.reason !== undefined && String(b.reason).trim() ? { reason: String(b.reason).trim() } : {}),
      ...(b.schoolName !== undefined ? { schoolName: String(b.schoolName).trim() || 'مدرسة الحديبية المتوسطة' } : {}),
      ...(b.issuerTitle !== undefined ? { issuerTitle: String(b.issuerTitle).trim() || 'رئيس النشاط الطلابي' } : {}),
      ...(b.issuerName !== undefined ? { issuerName: String(b.issuerName).trim() } : {}),
      ...(b.principalName !== undefined ? { principalName: String(b.principalName).trim() } : {}),
      ...(b.issueDate !== undefined && String(b.issueDate).trim() ? { issueDate: String(b.issueDate).trim() } : {}),
      ...(b.templateStyle !== undefined ? { templateStyle: normalizeCertTemplate(b.templateStyle) } : {}),
    };
    const r = await p.query(
      `UPDATE certificates SET student_id=$1, recipient_name=$2, grade_or_title=$3, certificate_type=$4, reason=$5, school_name=$6, issuer_title=$7, issuer_name=$8, principal_name=$9, issue_date=$10, template_style=$11 WHERE id=$12 RETURNING *`,
      [
        next.studentId, next.recipientName, next.gradeOrTitle, next.certificateType,
        next.reason, next.schoolName, next.issuerTitle, next.issuerName,
        next.principalName, next.issueDate, next.templateStyle, id,
      ]
    );
    const updatedCert = mapCertificate(r.rows[0]);
    await recordAuditLog(req.user, {
      category: 'certificates',
      action: 'certificate.update',
      actionLabel: 'تعديل بيانات شهادة',
      targetType: 'certificate',
      targetId: updatedCert.id,
      targetName: updatedCert.recipientName,
      details: `${updatedCert.certificateType} · ${updatedCert.issueDate}`,
    });
    res.json({ certificate: updatedCert });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث الشهادة' });
  }
});

app.delete('/api/certificates/:id', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'manage_certificates')) {
      return res.status(403).json({ error: 'حذف الشهادات يتطلب صلاحية إصدار الشهادات والتكريم' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    if (!isNeon) {
      const db = readLocal();
      const existing = (db.certificates || []).find((c) => c.id === id);
      if (!existing) return res.status(404).json({ error: 'الشهادة غير موجودة' });
      db.certificates = (db.certificates || []).filter((c) => c.id !== id);
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'certificates',
        action: 'certificate.delete',
        actionLabel: 'حذف شهادة شكر وتكريم',
        targetType: 'certificate',
        targetId: id,
        targetName: existing.recipientName,
        details: `${existing.certificateType} · تاريخها: ${existing.issueDate}`,
      });
      return res.json({ ok: true });
    }
    const r = await getPool().query('DELETE FROM certificates WHERE id=$1 RETURNING recipient_name, certificate_type, issue_date', [id]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'الشهادة غير موجودة' });
    await recordAuditLog(req.user, {
      category: 'certificates',
      action: 'certificate.delete',
      actionLabel: 'حذف شهادة شكر وتكريم',
      targetType: 'certificate',
      targetId: id,
      targetName: r.rows[0].recipient_name || `شهادة #${id}`,
      details: `${r.rows[0].certificate_type || ''} · تاريخها: ${r.rows[0].issue_date || ''}`,
    });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف الشهادة' });
  }
});

app.get('/api/leaderboard', requireAuth, async (req, res) => {
  try {
    const sysSettings = await getSystemSettingsSafe();
    const canViewLeaderboard =
      isMgmt(req.user.role, sysSettings) ||
      hasPerm(req.user, 'view_leaderboard') ||
      hasPerm(req.user, 'award_badges');
    if (
      !canViewLeaderboard ||
      isExemptUnit(req.user) ||
      isBroadcastRestrictedMember(req.user, sysSettings)
    ) {
      return res.status(403).json({ error: 'لوحة الترتيب مقيدة بصلاحية الاطلاع عليها' });
    }
    await ensureReady();
    let entries;
    if (!isNeon) {
      const db = readLocal();
      entries = computeLeaderboard(db.users, db.submissions || [], sysSettings);
    } else {
      const p = getPool();
      const [lbUR, lbSubR] = await Promise.all([
        p.query('SELECT id, member_code, full_name, role, unit, grade_or_dept, points, is_active, badges_json FROM users ORDER BY id ASC'),
        p.query("SELECT student_id, status FROM submissions WHERE status = 'approved'"),
      ]);
      entries = computeLeaderboard(lbUR.rows, lbSubR.rows, sysSettings);
    }
    const myRank = entries.find((e) => e.id === req.user.id)?.rank ?? null;
    res.json({ entries, myRank, totalRanked: entries.length, updatedAt: new Date().toISOString() });
  } catch {
    res.status(500).json({ error: 'تعذر جلب لوحة الترتيب' });
  }
});

app.post('/api/users/:id/badges', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'award_badges')) {
      return res.status(403).json({ error: 'منح الأوسمة والشارات يتطلب صلاحية منح الأوسمة والشارات' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const { key, label, tone, icon } = req.body || {};
    const cleanLabel = String(label || '').trim();
    if (!cleanLabel) return res.status(400).json({ error: 'يرجى كتابة اسم الشارة' });
    const [target, sysSettings] = await Promise.all([findUserById(id), getSystemSettingsSafe()]);
    if (!target) return res.status(404).json({ error: 'الطالب غير موجود' });
    if (isExemptUnit(target) || isBroadcastRestrictedMember(target, sysSettings)) {
      return res.status(403).json({ error: 'أفراد الإذاعة المدرسية وقسم المستثنى مستثنون من النقاط والشارات والإنجازات' });
    }

    const safeTone = ALLOWED_BADGE_TONES.includes(tone) ? tone : 'emerald';
    const safeIcon = ALLOWED_BADGE_ICONS.includes(icon) ? icon : 'star';
    const cleanKey = String(key || '').trim() || `custom_${Date.now()}`;
    const currentBadges = parseBadgesJson(target.badges);

    if (currentBadges.some((b) => (key && b.key === key) || b.label === cleanLabel)) {
      return res.status(400).json({ error: 'هذه الشارة ممنوحة للطالب مسبقاً' });
    }

    const badge = {
      id: `bdg_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      key: cleanKey,
      label: cleanLabel,
      tone: safeTone,
      icon: safeIcon,
      awardedAt: new Date().toISOString().slice(0, 10),
      awardedByName: req.user.fullName,
    };
    const nextBadges = [...currentBadges, badge];

    if (!isNeon) {
      const db = readLocal();
      const idx = db.users.findIndex((u) => u.id === id);
      if (idx === -1) return res.status(404).json({ error: 'الطالب غير موجود' });
      db.users[idx].badges = nextBadges;
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'badges',
        action: 'badge.award',
        actionLabel: 'منح وسام أو شارة تميز',
        targetType: 'user',
        targetId: target.id,
        targetName: target.fullName,
        details: `الشارة: ${badge.label}`,
      });
      return res.status(201).json({ user: sanitizeUser(db.users[idx], req.user), badge });
    }

    const r = await getPool().query('UPDATE users SET badges_json=$1 WHERE id=$2 RETURNING *', [JSON.stringify(nextBadges), id]);
    invalidateUserCache(id, 'activity');
    await recordAuditLog(req.user, {
      category: 'badges',
      action: 'badge.award',
      actionLabel: 'منح وسام أو شارة تميز',
      targetType: 'user',
      targetId: target.id,
      targetName: target.fullName,
      details: `الشارة: ${badge.label}`,
    });
    res.status(201).json({ user: sanitizeUser(mapUser(r.rows[0]), req.user), badge });
  } catch {
    res.status(500).json({ error: 'تعذر منح الشارة' });
  }
});

app.delete('/api/users/:id/badges/:badgeId', requireAuth, async (req, res) => {
  try {
    if (!hasPerm(req.user, 'award_badges')) {
      return res.status(403).json({ error: 'سحب الشارات يتطلب صلاحية منح الأوسمة والشارات' });
    }
    await ensureReady();
    const id = Number(req.params.id);
    const badgeId = String(req.params.badgeId || '').trim();
    const target = await findUserById(id);
    if (!target) return res.status(404).json({ error: 'الطالب غير موجود' });
    const currentBadges = parseBadgesJson(target.badges);
    const removedBadge = currentBadges.find((b) => b.id === badgeId);
    const nextBadges = currentBadges.filter((b) => b.id !== badgeId);

    if (!isNeon) {
      const db = readLocal();
      const idx = db.users.findIndex((u) => u.id === id);
      if (idx === -1) return res.status(404).json({ error: 'الطالب غير موجود' });
      db.users[idx].badges = nextBadges;
      writeLocal(db);
      await recordAuditLog(req.user, {
        category: 'badges',
        action: 'badge.revoke',
        actionLabel: 'سحب شارة تميز',
        targetType: 'user',
        targetId: target.id,
        targetName: target.fullName,
        details: removedBadge ? `الشارة المسحوبة: ${removedBadge.label}` : `معرف الشارة: ${badgeId}`,
      });
      return res.json({ user: sanitizeUser(db.users[idx], req.user) });
    }

    const r = await getPool().query('UPDATE users SET badges_json=$1 WHERE id=$2 RETURNING *', [JSON.stringify(nextBadges), id]);
    invalidateUserCache(id, 'activity');
    await recordAuditLog(req.user, {
      category: 'badges',
      action: 'badge.revoke',
      actionLabel: 'سحب شارة تميز',
      targetType: 'user',
      targetId: target.id,
      targetName: target.fullName,
      details: removedBadge ? `الشارة المسحوبة: ${removedBadge.label}` : `معرف الشارة: ${badgeId}`,
    });
    res.json({ user: sanitizeUser(mapUser(r.rows[0]), req.user) });
  } catch {
    res.status(500).json({ error: 'تعذر إزالة الشارة' });
  }
});

// ===== الدردشة العامة — البث المباشر والحذف التلقائي بعد يومين =====
const mapPgChatMessage = (r) => {
  let replyTo = r.reply_to;
  if (typeof replyTo === 'string') {
    try { replyTo = JSON.parse(replyTo); } catch { replyTo = null; }
  }
  return {
    id: r.id,
    senderId: Number(r.sender_id),
    senderName: r.sender_name || '',
    senderRole: r.sender_role || 'member',
    senderUnit: r.sender_unit || 'activity_1',
    senderIsSupreme: Boolean(r.sender_is_supreme),
    text: r.text_content || '',
    imageData: r.image_data || null,
    replyTo: replyTo || null,
    createdAt: new Date(r.created_at).toISOString(),
    expiresAt: new Date(r.expires_at).toISOString(),
  };
};

const normalizeIdList = (raw) => {
  if (!Array.isArray(raw)) return [];
  return Array.from(new Set(raw.map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0)));
};

const normalizeChatSettings = (raw) => {
  const s = raw && typeof raw === 'object' ? raw : {};
  return {
    mutedAll: Boolean(s.mutedAll),
    mutedByName: s.mutedByName ? String(s.mutedByName) : null,
    mutedUserIds: normalizeIdList(s.mutedUserIds),
    allowedUserIds: normalizeIdList(s.allowedUserIds),
    imageMode: s.imageMode === 'selected' ? 'selected' : 'all',
    allowedImageUserIds: normalizeIdList(s.allowedImageUserIds),
    deniedImageUserIds: normalizeIdList(s.deniedImageUserIds),
    updatedAt: s.updatedAt ? String(s.updatedAt) : new Date().toISOString(),
  };
};

const mapPgChatSettings = (r) => {
  let mod = {};
  if (r?.moderation_json) {
    try {
      mod = typeof r.moderation_json === 'string' ? JSON.parse(r.moderation_json) : r.moderation_json;
    } catch { mod = {}; }
  }
  return normalizeChatSettings({
    mutedAll: Boolean(r?.muted_all),
    mutedByName: r?.muted_by_name || null,
    mutedUserIds: mod?.mutedUserIds,
    allowedUserIds: mod?.allowedUserIds,
    imageMode: mod?.imageMode,
    allowedImageUserIds: mod?.allowedImageUserIds,
    deniedImageUserIds: mod?.deniedImageUserIds,
    updatedAt: r?.updated_at ? new Date(r.updated_at).toISOString() : new Date().toISOString(),
  });
};

const getPgChatTable = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinic_chat_messages' : b === 'system' ? 'system_chat_messages' : 'chat_messages';
};
const getPgChatSettingsId = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 3 : b === 'system' ? 2 : 1;
};
const getLocalChatKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinicChatMessages' : b === 'system' ? 'systemChatMessages' : 'chatMessages';
};
const getLocalChatSettingsKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinicChatSettings' : b === 'system' ? 'systemChatSettings' : 'chatSettings';
};

async function purgeExpiredChatMessages(branch = 'activity', force = false) {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    const db = readLocal();
    const key = getLocalChatKey(resolvedBranch);
    const list = Array.isArray(db[key]) ? db[key] : [];
    const nowMs = Date.now();
    const removedIds = new Set();
    const kept = list.filter((m) => {
      const expMs = Date.parse(m.expiresAt || '');
      const createdMs = Date.parse(m.createdAt || '');
      const keep = Number.isFinite(expMs)
        ? expMs > nowMs
        : Number.isFinite(createdMs)
          ? nowMs - createdMs < CHAT_RETENTION_MS
          : true;
      if (!keep) removedIds.add(Number(m.id));
      return keep;
    });
    const removed = removedIds.size;
    if (removed > 0) {
      db[key] = kept;
      db.chatMessageReads = (db.chatMessageReads || []).filter(
        (r) => !(r.branch === resolvedBranch && removedIds.has(Number(r.messageId)))
      );
      writeLocal(db);
    }
    return removed;
  }
  const nowMs = Date.now();
  const lastPurge = _chatLastPurgeAt.get(resolvedBranch) || 0;
  if (!force && nowMs - lastPurge < SERVER_CACHE_TTL.chatPurge) {
    return 0;
  }
  _chatLastPurgeAt.set(resolvedBranch, nowMs);
  const table = getPgChatTable(resolvedBranch);
  const r = await getPool().query(
    `DELETE FROM ${table} WHERE expires_at <= NOW() OR created_at <= NOW() - INTERVAL '2 days' RETURNING id`
  );
  const ids = (r.rows || []).map((row) => Number(row.id)).filter((n) => Number.isInteger(n) && n > 0);
  if (ids.length > 0) {
    await getPool().query(
      'DELETE FROM chat_message_reads WHERE branch = $1 AND message_id = ANY($2::int[])',
      [resolvedBranch, ids]
    );
    invalidateChatCache(resolvedBranch);
  }
  return ids.length;
}

async function getChatSettings(branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) return normalizeChatSettings(readLocal()[getLocalChatSettingsKey(resolvedBranch)]);
  const r = await getPool().query('SELECT * FROM chat_settings WHERE id = $1 LIMIT 1', [getPgChatSettingsId(resolvedBranch)]);
  return mapPgChatSettings(r.rows[0]);
}

async function updateChatSettings(patch, actorName, branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  const current = await getChatSettings(resolvedBranch);
  const nextMutedAll = patch.mutedAll !== undefined ? Boolean(patch.mutedAll) : current.mutedAll;
  const nextMutedByName = nextMutedAll
    ? (patch.mutedAll !== undefined ? actorName : (current.mutedByName || actorName))
    : null;
  const next = normalizeChatSettings({
    mutedAll: nextMutedAll,
    mutedByName: nextMutedByName,
    mutedUserIds: patch.mutedUserIds !== undefined ? patch.mutedUserIds : current.mutedUserIds,
    allowedUserIds: patch.allowedUserIds !== undefined ? patch.allowedUserIds : current.allowedUserIds,
    imageMode: patch.imageMode !== undefined ? patch.imageMode : current.imageMode,
    allowedImageUserIds: patch.allowedImageUserIds !== undefined ? patch.allowedImageUserIds : current.allowedImageUserIds,
    deniedImageUserIds: patch.deniedImageUserIds !== undefined ? patch.deniedImageUserIds : current.deniedImageUserIds,
    updatedAt: new Date().toISOString(),
  });
  if (!isNeon) {
    const db = readLocal();
    db[getLocalChatSettingsKey(resolvedBranch)] = next;
    writeLocal(db);
    return next;
  }
  const modJson = JSON.stringify({
    mutedUserIds: next.mutedUserIds,
    allowedUserIds: next.allowedUserIds,
    imageMode: next.imageMode,
    allowedImageUserIds: next.allowedImageUserIds,
    deniedImageUserIds: next.deniedImageUserIds,
  });
  const r = await getPool().query(
    `INSERT INTO chat_settings (id, muted_all, muted_by_name, moderation_json, updated_at)
     VALUES ($1, $2, $3, $4::jsonb, NOW())
     ON CONFLICT (id) DO UPDATE SET
       muted_all = $2,
       muted_by_name = $3,
       moderation_json = $4::jsonb,
       updated_at = NOW()
     RETURNING *`,
    [getPgChatSettingsId(resolvedBranch), next.mutedAll, next.mutedByName, modJson]
  );
  return mapPgChatSettings(r.rows[0]);
}

async function setChatMute(mutedAll, actorName, branch = 'activity') {
  return updateChatSettings({ mutedAll }, actorName, branch);
}

async function getChatReadsForMessages(branch, messageIds) {
  const byMsg = new Map();
  const cleanIds = normalizeIdList(messageIds);
  if (cleanIds.length === 0) return byMsg;
  const idSet = new Set(cleanIds);
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    const reads = readLocal().chatMessageReads || [];
    for (const r of reads) {
      if (r.branch !== resolvedBranch || !idSet.has(Number(r.messageId))) continue;
      const list = byMsg.get(Number(r.messageId)) || [];
      list.push({
        userId: Number(r.userId),
        fullName: String(r.fullName || ''),
        role: String(r.role || 'student'),
        readAt: String(r.readAt || ''),
      });
      byMsg.set(Number(r.messageId), list);
    }
    return byMsg;
  }
  const r = await getPool().query(
    `SELECT message_id, user_id, full_name, role, read_at
     FROM chat_message_reads
     WHERE branch = $1 AND message_id = ANY($2::int[])
     ORDER BY read_at ASC`,
    [resolvedBranch, cleanIds]
  );
  for (const row of r.rows) {
    const mid = Number(row.message_id);
    const list = byMsg.get(mid) || [];
    list.push({
      userId: Number(row.user_id),
      fullName: String(row.full_name || ''),
      role: String(row.role || 'student'),
      readAt: row.read_at ? new Date(row.read_at).toISOString() : new Date().toISOString(),
    });
    byMsg.set(mid, list);
  }
  return byMsg;
}

async function markChatMessagesRead(branch, messageIds, reader) {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  const cleanIds = normalizeIdList(messageIds);
  const nowIso = new Date().toISOString();
  if (cleanIds.length === 0) return { newlyReadIds: [], readAt: nowIso };
  if (!isNeon) {
    const db = readLocal();
    const msgKey = getLocalChatKey(resolvedBranch);
    const validIds = new Set((db[msgKey] || []).map((m) => Number(m.id)));
    db.chatMessageReads = Array.isArray(db.chatMessageReads) ? db.chatMessageReads : [];
    const existingKeys = new Set(
      db.chatMessageReads
        .filter((r) => r.branch === resolvedBranch && Number(r.userId) === Number(reader.id))
        .map((r) => Number(r.messageId))
    );
    const newlyReadIds = [];
    for (const mid of cleanIds) {
      if (!validIds.has(mid) || existingKeys.has(mid)) continue;
      db.chatMessageReads.push({
        branch: resolvedBranch,
        messageId: mid,
        userId: Number(reader.id),
        fullName: String(reader.fullName || ''),
        role: String(reader.role || 'student'),
        readAt: nowIso,
      });
      existingKeys.add(mid);
      newlyReadIds.push(mid);
    }
    if (newlyReadIds.length > 0) writeLocal(db);
    return { newlyReadIds, readAt: nowIso };
  }
  const table = getPgChatTable(resolvedBranch);
  const validRes = await getPool().query(
    `SELECT id FROM ${table} WHERE id = ANY($1::int[])`,
    [cleanIds]
  );
  const validIds = (validRes.rows || []).map((row) => Number(row.id));
  const newlyReadIds = [];
  for (const mid of validIds) {
    const ins = await getPool().query(
      `INSERT INTO chat_message_reads (branch, message_id, user_id, full_name, role, read_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (branch, message_id, user_id) DO NOTHING
       RETURNING message_id`,
      [resolvedBranch, mid, Number(reader.id), String(reader.fullName || ''), String(reader.role || 'student')]
    );
    if ((ins.rowCount ?? 0) > 0) newlyReadIds.push(mid);
  }
  return { newlyReadIds, readAt: nowIso };
}

async function countChatMessages(branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    const list = readLocal()[getLocalChatKey(resolvedBranch)];
    return Array.isArray(list) ? list.length : 0;
  }
  const r = await getPool().query(`SELECT COUNT(*)::int AS cnt FROM ${getPgChatTable(resolvedBranch)}`);
  return Number(r.rows[0]?.cnt || 0);
}

async function listChatMessages(limit = 150, branch = 'activity', includeReads = false) {
  const resolvedBranch = normalizeSystemBranch(branch);
  await purgeExpiredChatMessages(resolvedBranch);
  let messages;
  if (!isNeon) {
    const list = readLocal()[getLocalChatKey(resolvedBranch)];
    messages = (Array.isArray(list) ? list : []).slice(-limit);
  } else {
    const cacheKey = `${resolvedBranch}:${limit}`;
    const cached = _chatListCache.get(cacheKey);
    if (cached && Date.now() < cached.expiresAt) {
      messages = cached.rows;
    } else {
      const table = getPgChatTable(resolvedBranch);
      const r = await getPool().query(
        `SELECT * FROM (SELECT * FROM ${table} ORDER BY id DESC LIMIT $1) sub ORDER BY id ASC`,
        [limit]
      );
      messages = r.rows.map(mapPgChatMessage);
      _chatListCache.set(cacheKey, { rows: messages, expiresAt: Date.now() + SERVER_CACHE_TTL.chat });
    }
  }
  if (!includeReads) return messages;
  const readsByMsg = await getChatReadsForMessages(resolvedBranch, messages.map((m) => m.id));
  return messages.map((m) => ({
    ...m,
    readBy: readsByMsg.get(m.id) || [],
  }));
}

const chatClients = new Set();

function getOnlineChatUsers(branch = 'activity') {
  const resolvedBranch = normalizeSystemBranch(branch);
  const byId = new Map();
  for (const c of chatClients) {
    if (c.branch !== resolvedBranch) continue;
    if (c.ws.readyState !== WebSocket.OPEN) continue;
    if (!byId.has(c.user.id)) {
      byId.set(c.user.id, {
        id: c.user.id,
        fullName: c.user.fullName,
        role: c.user.role,
        isSupreme: isSupremePresident(c.user),
      });
    }
  }
  const roleWeight = (u) => {
    if (u.isSupreme) return 0;
    if (u.role === 'president') return 1;
    if (u.role === 'vice_president') return 2;
    if (u.role === 'teacher') return 3;
    if (u.role === 'officer') return 4;
    return 5;
  };
  return Array.from(byId.values()).sort((a, b) => {
    const d = roleWeight(a) - roleWeight(b);
    return d !== 0 ? d : a.fullName.localeCompare(b.fullName, 'ar');
  });
}

function broadcastChatEvent(payload, branch = 'activity') {
  const resolvedBranch = normalizeSystemBranch(branch);
  const raw = JSON.stringify(payload);
  for (const c of chatClients) {
    if (c.branch !== resolvedBranch) continue;
    if (c.ws.readyState === WebSocket.OPEN) {
      try { c.ws.send(raw); } catch { /* ignore */ }
    }
  }
}

function broadcastChatModeratorsEvent(payload, branch = 'activity') {
  const resolvedBranch = normalizeSystemBranch(branch);
  const raw = JSON.stringify(payload);
  for (const c of chatClients) {
    if (c.branch !== resolvedBranch) continue;
    if (c.ws.readyState !== WebSocket.OPEN) continue;
    if (!canModerateChat(c.user)) continue;
    try { c.ws.send(raw); } catch { /* ignore */ }
  }
}

function broadcastChatPresence(branch = 'activity') {
  const resolvedBranch = normalizeSystemBranch(branch);
  broadcastChatEvent({ type: 'chat:presence', onlineUsers: getOnlineChatUsers(resolvedBranch) }, resolvedBranch);
}

function broadcastGroupChatEvent(group, payload, branch = 'activity') {
  const resolvedBranch = normalizeSystemBranch(branch);
  const raw = JSON.stringify(payload);
  for (const c of chatClients) {
    if (c.branch !== resolvedBranch) continue;
    if (c.ws.readyState !== WebSocket.OPEN) continue;
    if (!canAccessGroup(c.user, group)) continue;
    try { c.ws.send(raw); } catch { /* ignore */ }
  }
}

function canUserTalkServer(user, settings) {
  if (canModerateChat(user)) return { allowed: true };
  if (settings.mutedAll) {
    if ((settings.allowedUserIds || []).includes(user.id)) return { allowed: true };
    return { allowed: false, reason: 'الدردشة مكتومة حالياً ومسموحة لأعضاء محددين فقط' };
  }
  if ((settings.mutedUserIds || []).includes(user.id)) {
    return { allowed: false, reason: 'تم كتمك من الكتابة في الدردشة العامة حالياً من قِبل الإدارة' };
  }
  return { allowed: true };
}

function canUserSendChatImagesServer(user, settings) {
  if (canModerateChat(user)) return { allowed: true };
  if (settings.imageMode === 'selected') {
    if ((settings.allowedImageUserIds || []).includes(user.id)) return { allowed: true };
    return { allowed: false, reason: 'إرسال الصور مخصص لأعضاء محددين فقط من قِبل الإدارة' };
  }
  if ((settings.deniedImageUserIds || []).includes(user.id)) {
    return { allowed: false, reason: 'تم إيقاف صلاحية إرسال الصور لحسابك في الدردشة العامة' };
  }
  return { allowed: true };
}

async function buildChatMembersSummary(branch = 'activity') {
  const users = await listAllUsersForGroups(branch);
  return users
    .filter((u) => u.isActive)
    .map((u) => ({
      id: u.id,
      fullName: u.fullName,
      role: u.role,
      unit: u.unit,
      isSupreme: isSupremePresident(u),
      isModerator: canModerateChat(u),
      isActive: u.isActive,
    }))
    .sort((a, b) => {
      if (a.isSupreme !== b.isSupreme) return a.isSupreme ? -1 : 1;
      if (a.isModerator !== b.isModerator) return a.isModerator ? -1 : 1;
      return a.fullName.localeCompare(b.fullName, 'ar');
    });
}

app.get('/api/chat/state', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    if (branch === 'activity' && isExemptUnit(req.user)) {
      return res.status(403).json({ error: 'الدردشة العامة غير متاحة لحسابات قسم مستثنى' });
    }
    const isMod = canModerateChat(req.user);
    const [messages, settings, chatMembers] = await Promise.all([
      listChatMessages(150, branch, isMod),
      getChatSettings(branch),
      isMod ? buildChatMembersSummary(branch) : Promise.resolve(undefined),
    ]);
    res.json({
      messages,
      settings,
      onlineUsers: getOnlineChatUsers(branch),
      retentionHours: CHAT_RETENTION_HOURS,
      ...(isMod ? { chatMembers } : {}),
    });
  } catch {
    res.status(500).json({ error: 'تعذر تحميل بيانات الدردشة' });
  }
});

app.post('/api/chat/messages', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const user = req.user;
    if (branch === 'activity') {
      if (isExemptUnit(user)) {
        return res.status(403).json({ error: 'الدردشة العامة غير متاحة لحسابات قسم مستثنى' });
      }
      const sysSettingsChat = await getSystemSettingsSafe('activity');
      if (isBroadcastRestrictedMember(user, sysSettingsChat)) {
        return res.status(403).json({ error: 'الدردشة العامة غير متاحة لحسابات لجنة أو رتبة الإذاعة المدرسية' });
      }
    }
    const settings = await getChatSettings(branch);
    const talkCheck = canUserTalkServer(user, settings);
    if (!talkCheck.allowed) {
      return res.status(403).json({
        error:
          settings.mutedAll && settings.mutedByName
            ? `${talkCheck.reason} (بواسطة ${settings.mutedByName})`
            : talkCheck.reason,
      });
    }

    const body = req.body || {};
    const text = String(body.text || '').trim().slice(0, 1500);
    let imageData = null;
    if (typeof body.imageData === 'string' && body.imageData.trim()) {
      const imageCheck = canUserSendChatImagesServer(user, settings);
      if (!imageCheck.allowed) {
        return res.status(403).json({ error: imageCheck.reason });
      }
      const candidate = body.imageData.trim();
      if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(candidate)) {
        return res.status(400).json({ error: 'صيغة الصورة غير مدعومة (يرجى رفع PNG أو JPG أو WebP)' });
      }
      if (candidate.length > MAX_CHAT_IMAGE_CHARS) {
        return res.status(400).json({ error: 'حجم الصورة كبير جداً بعد الضغط، يرجى اختيار صورة أصغر' });
      }
      imageData = candidate;
    }

    if (!text && !imageData) {
      return res.status(400).json({ error: 'يرجى كتابة رسالة أو إرفاق صورة قبل الإرسال' });
    }

    let replyTo = null;
    if (body.replyTo && Number.isFinite(Number(body.replyTo.id))) {
      replyTo = {
        id: Number(body.replyTo.id),
        senderName: String(body.replyTo.senderName || '').trim().slice(0, 80) || 'عضو',
        snippet: String(body.replyTo.snippet || '').trim().slice(0, 140) || 'صورة مرفقة',
      };
    }

    await purgeExpiredChatMessages(branch);
    let message;
    if (!isNeon) {
      const db = readLocal();
      const counterKey = getLocalChatKey(branch);
      db[counterKey] = Array.isArray(db[counterKey]) ? db[counterKey] : [];
      db.counters[counterKey] = (db.counters[counterKey] || 0) + 1;
      const nowMs = Date.now();
      message = {
        id: db.counters[counterKey],
        senderId: user.id,
        senderName: user.fullName,
        senderRole: user.role,
        senderUnit: user.unit,
        senderIsSupreme: isSupremePresident(user),
        text,
        imageData,
        replyTo,
        createdAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + CHAT_RETENTION_MS).toISOString(),
      };
      db[counterKey].push(message);
      writeLocal(db);
    } else {
      const table = getPgChatTable(branch);
      const r = await getPool().query(
        `INSERT INTO ${table}
          (sender_id, sender_name, sender_role, sender_unit, sender_is_supreme, text_content, image_data, reply_to, created_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb, NOW(), NOW() + INTERVAL '2 days') RETURNING *`,
        [
          user.id,
          user.fullName,
          user.role,
          user.unit,
          isSupremePresident(user),
          text,
          imageData,
          replyTo ? JSON.stringify(replyTo) : null,
        ]
      );
      message = mapPgChatMessage(r.rows[0]);
      invalidateChatCache(branch);
    }

    const modMessage = { ...message, readBy: [] };
    const plainSerialized = JSON.stringify({ type: 'chat:message:created', message });
    const modSerialized = JSON.stringify({ type: 'chat:message:created', message: modMessage });
    for (const c of chatClients) {
      if (c.branch !== branch) continue;
      if (c.ws.readyState !== WebSocket.OPEN) continue;
      try { c.ws.send(canModerateChat(c.user) ? modSerialized : plainSerialized); } catch { /* ignore */ }
    }
    if (branch === 'activity') {
      void sendPushNotificationForChatMessage(message);
    }
    res.status(201).json({ message: canModerateChat(user) ? modMessage : message });
  } catch {
    res.status(500).json({ error: 'تعذر إرسال الرسالة' });
  }
});

// ===== إشعارات الخلفية (Web Push Notifications) =====
function normalizeVapidKeys(rawPrivate, rawPublic) {
  const cleanPriv = String(rawPrivate || '')
    .replace(/-----BEGIN[^-]+-----|-----END[^-]+-----/g, '')
    .replace(/[^A-Za-z0-9+/=_-]/g, '')
    .trim();
  const cleanPub = String(rawPublic || '').trim();
  if (!cleanPriv) return null;

  const isValidRawPub = (() => {
    if (!cleanPub || cleanPub.includes('ECPublicKey') || cleanPub.includes('object at')) return false;
    try {
      return Buffer.from(cleanPub, 'base64url').length === 65;
    } catch {
      return false;
    }
  })();

  try {
    const der = Buffer.from(cleanPriv, 'base64');
    const privKeyObj = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    const jwk = privKeyObj.export({ format: 'jwk' });
    if (jwk.crv === 'P-256' && jwk.d && jwk.x && jwk.y) {
      const derivedPub = Buffer.concat([
        Buffer.from([0x04]),
        Buffer.from(jwk.x, 'base64url'),
        Buffer.from(jwk.y, 'base64url'),
      ]).toString('base64url');
      return {
        privateKey: jwk.d,
        publicKey: isValidRawPub ? cleanPub : derivedPub,
      };
    }
  } catch {
    // Try raw 32-byte scalar next
  }

  try {
    const rawScalar = Buffer.from(cleanPriv, 'base64url');
    if (rawScalar.length === 32) {
      const ecdh = crypto.createECDH('prime256v1');
      ecdh.setPrivateKey(rawScalar);
      const derivedPub = ecdh.getPublicKey(null, 'uncompressed').toString('base64url');
      return {
        privateKey: rawScalar.toString('base64url'),
        publicKey: isValidRawPub ? cleanPub : derivedPub,
      };
    }
  } catch {
    // Invalid private key
  }
  return null;
}

async function getOrCreatePushVapidKeys() {
  await ensureReady();
  if (!isNeon) {
    const db = readLocal();
    if (db.pushVapidKeys?.publicKey && db.pushVapidKeys?.privateKey) {
      return db.pushVapidKeys;
    }
    const generated = webpush.generateVAPIDKeys();
    db.pushVapidKeys = generated;
    writeLocal(db);
    return generated;
  }
  const p = getPool();
  const existing = await p.query('SELECT public_key, private_key FROM push_vapid_config WHERE id = 1 LIMIT 1');
  if (existing.rows[0]?.public_key && existing.rows[0]?.private_key) {
    return { publicKey: existing.rows[0].public_key, privateKey: existing.rows[0].private_key };
  }
  const generated = webpush.generateVAPIDKeys();
  const inserted = await p.query(
    `INSERT INTO push_vapid_config (id, public_key, private_key, updated_at)
     VALUES (1, $1, $2, NOW())
     ON CONFLICT (id) DO UPDATE SET updated_at = push_vapid_config.updated_at
     RETURNING public_key, private_key`,
    [generated.publicKey, generated.privateKey]
  );
  return { publicKey: inserted.rows[0].public_key, privateKey: inserted.rows[0].private_key };
}

async function getActiveVapidConfig() {
  const subject = (process.env.VAPID_SUBJECT || 'mailto:admin@student-activity.edu.sa').trim();
  const envPriv = (process.env.VAPID_PRIVATE_KEY || '').trim();
  const envPub = (process.env.VAPID_PUBLIC_KEY || '').trim();
  if (envPriv) {
    const normalized = normalizeVapidKeys(envPriv, envPub);
    if (normalized) {
      return { ...normalized, subject, source: 'env' };
    }
    console.warn('VAPID_PRIVATE_KEY is invalid P-256 format; falling back to stored VAPID keys.');
  }
  const stored = await getOrCreatePushVapidKeys();
  return { ...stored, subject, source: 'db' };
}

async function savePushSubscriptionRecord(input) {
  await ensureReady();
  const now = new Date().toISOString();
  if (!isNeon) {
    const db = readLocal();
    const list = db.pushSubscriptions || [];
    const idx = list.findIndex((s) => s.endpoint === input.endpoint);
    if (idx !== -1) {
      list[idx] = {
        ...list[idx],
        userId: input.userId,
        keys: { p256dh: input.p256dh, auth: input.auth },
        userAgent: input.userAgent,
        updatedAt: now,
      };
    } else {
      list.push({
        id: list.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1,
        userId: input.userId,
        endpoint: input.endpoint,
        keys: { p256dh: input.p256dh, auth: input.auth },
        userAgent: input.userAgent,
        createdAt: now,
        updatedAt: now,
      });
    }
    db.pushSubscriptions = list;
    writeLocal(db);
    return;
  }
  await getPool().query(
    `INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth, user_agent, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
     ON CONFLICT (endpoint) DO UPDATE
       SET user_id = EXCLUDED.user_id,
           p256dh = EXCLUDED.p256dh,
           auth = EXCLUDED.auth,
           user_agent = EXCLUDED.user_agent,
           updated_at = NOW()`,
    [input.userId, input.endpoint, input.p256dh, input.auth, input.userAgent.slice(0, 300)]
  );
}

async function deletePushSubscriptionByEndpoint(endpoint, userId) {
  await ensureReady();
  if (!isNeon) {
    const db = readLocal();
    db.pushSubscriptions = (db.pushSubscriptions || []).filter((s) =>
      userId ? !(s.endpoint === endpoint && s.userId === userId) : s.endpoint !== endpoint
    );
    writeLocal(db);
    return;
  }
  if (userId) {
    await getPool().query('DELETE FROM push_subscriptions WHERE endpoint = $1 AND user_id = $2', [endpoint, userId]);
  } else {
    await getPool().query('DELETE FROM push_subscriptions WHERE endpoint = $1', [endpoint]);
  }
}

async function listAllPushSubscriptions() {
  await ensureReady();
  if (!isNeon) return readLocal().pushSubscriptions || [];
  const r = await getPool().query('SELECT id, user_id, endpoint, p256dh, auth, user_agent, created_at, updated_at FROM push_subscriptions');
  return r.rows.map((row) => ({
    id: row.id,
    userId: Number(row.user_id),
    endpoint: row.endpoint,
    keys: { p256dh: row.p256dh, auth: row.auth },
    userAgent: row.user_agent || '',
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
  }));
}

async function sendPushNotificationForChatMessage(message) {
  try {
    const [config, subscriptions] = await Promise.all([
      getActiveVapidConfig(),
      listAllPushSubscriptions(),
    ]);
    const targets = subscriptions.filter((sub) => sub.userId !== message.senderId);
    if (targets.length === 0) return;

    webpush.setVapidDetails(config.subject, config.publicKey, config.privateKey);
    const bodyText = message.text
      ? String(message.text).slice(0, 140)
      : 'أرسل صورة جديدة في الدردشة العامة';
    const payload = JSON.stringify({
      title: `${message.senderName} · الدردشة العامة`,
      body: bodyText,
      icon: '/assets/system-logo.jpeg',
      badge: '/assets/system-logo.jpeg',
      tag: 'public-chat-message',
      messageId: message.id,
      data: { url: '/?section=chat', messageId: message.id },
    });

    await Promise.all(
      targets.map(async (sub) => {
        try {
          await webpush.sendNotification(
            { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } },
            payload,
            { TTL: 60 * 60 * 24 }
          );
        } catch (err) {
          const statusCode = err?.statusCode;
          if (statusCode === 404 || statusCode === 410) {
            await deletePushSubscriptionByEndpoint(sub.endpoint);
          } else {
            console.error('Web Push send error:', statusCode || err);
          }
        }
      })
    );
  } catch (err) {
    console.error('sendPushNotificationForChatMessage failed:', err);
  }
}

app.get('/api/push/public-key', requireAuth, async (_req, res) => {
  try {
    const config = await getActiveVapidConfig();
    res.json({ publicKey: config.publicKey, source: config.source });
  } catch {
    res.status(500).json({ error: 'تعذر جلب مفتاح الإشعارات' });
  }
});

app.post('/api/save-subscription', requireAuth, async (req, res) => {
  try {
    const raw = req.body || {};
    const sub = raw.subscription || raw;
    const endpoint = String(sub.endpoint || '').trim();
    const p256dh = String(sub.keys?.p256dh || '').trim();
    const auth = String(sub.keys?.auth || '').trim();
    if (!endpoint || !p256dh || !auth || !/^https?:\/\//i.test(endpoint)) {
      return res.status(400).json({ error: 'بيانات اشتراك الإشعارات غير صالحة' });
    }
    await savePushSubscriptionRecord({
      userId: req.user.id,
      endpoint,
      p256dh,
      auth,
      userAgent: String(req.headers['user-agent'] || ''),
    });
    res.status(201).json({ ok: true, subscribed: true });
  } catch {
    res.status(500).json({ error: 'تعذر حفظ اشتراك الإشعارات' });
  }
});

app.post('/api/remove-subscription', requireAuth, async (req, res) => {
  try {
    const endpoint = String(req.body?.endpoint || '').trim();
    if (!endpoint) return res.status(400).json({ error: 'معرف الاشتراك مطلوب' });
    await deletePushSubscriptionByEndpoint(endpoint, req.user.id);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر إلغاء اشتراك الإشعارات' });
  }
});

app.delete('/api/chat/messages/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const branch = req.authBranch || 'activity';
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return res.status(400).json({ error: 'معرف الرسالة غير صالح' });
    let existing = null;
    if (!isNeon) {
      const key = getLocalChatKey(branch);
      existing = (readLocal()[key] || []).find((m) => m.id === id) || null;
    } else {
      const r = await getPool().query(`SELECT * FROM ${getPgChatTable(branch)} WHERE id = $1 LIMIT 1`, [id]);
      existing = r.rows[0] ? mapPgChatMessage(r.rows[0]) : null;
    }
    if (!existing) return res.status(404).json({ error: 'الرسالة غير موجودة أو انتهت صلاحيتها' });
    if (existing.senderId !== req.user.id && !canModerateChat(req.user)) {
      return res.status(403).json({ error: 'لا يمكنك حذف رسائل الآخرين' });
    }
    if (!isNeon) {
      const db = readLocal();
      const key = getLocalChatKey(branch);
      db[key] = (db[key] || []).filter((m) => m.id !== id);
      db.chatMessageReads = (db.chatMessageReads || []).filter(
        (r) => !(r.branch === branch && Number(r.messageId) === id)
      );
      writeLocal(db);
    } else {
      await getPool().query(`DELETE FROM ${getPgChatTable(branch)} WHERE id = $1`, [id]);
      await getPool().query('DELETE FROM chat_message_reads WHERE branch = $1 AND message_id = $2', [branch, id]);
      invalidateChatCache(branch);
    }
    if (existing.senderId !== req.user.id) {
      await recordAuditLog(
        req.user,
        {
          category: 'chat',
          action: 'chat.delete',
          actionLabel: 'حذف رسالة في الدردشة العامة',
          targetType: 'user',
          targetId: existing.senderId,
          targetName: existing.senderName,
          details: existing.text ? `نص الرسالة: ${existing.text.slice(0, 80)}` : 'رسالة تحتوي على صورة',
        },
        branch
      );
    }
    broadcastChatEvent({ type: 'chat:message:deleted', id }, branch);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر حذف الرسالة' });
  }
});

app.post('/api/chat/clear', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    if (!canModerateChat(req.user)) {
      return res.status(403).json({ error: 'مسح الدردشة مخصص لأصحاب صلاحية الإشراف على الدردشة فقط' });
    }
    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      db[getLocalChatKey(branch)] = [];
      db.chatMessageReads = (db.chatMessageReads || []).filter((r) => r.branch !== branch);
      writeLocal(db);
    } else {
      await getPool().query(`DELETE FROM ${getPgChatTable(branch)}`);
      await getPool().query('DELETE FROM chat_message_reads WHERE branch = $1', [branch]);
      invalidateChatCache(branch);
    }
    await recordAuditLog(
      req.user,
      {
        category: 'chat',
        action: 'chat.clear',
        actionLabel: 'مسح الدردشة العامة بالكامل',
        targetType: 'chat',
        targetId: null,
        targetName: 'الدردشة العامة',
        details: 'تم تنظيف جميع رسائل الدردشة العامة',
      },
      branch
    );
    broadcastChatEvent({ type: 'chat:cleared', clearedByName: req.user.fullName }, branch);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'تعذر مسح المحادثة' });
  }
});

app.patch('/api/chat/mute', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    if (!canModerateChat(req.user)) {
      return res.status(403).json({ error: 'التحكم بإسكات الدردشة مخصص لأصحاب صلاحية الإشراف على الدردشة فقط' });
    }
    const mutedAll = Boolean(req.body?.mutedAll);
    const settings = await setChatMute(mutedAll, req.user.fullName, branch);
    await recordAuditLog(
      req.user,
      {
        category: 'chat',
        action: 'chat.mute',
        actionLabel: mutedAll ? 'كتم الدردشة العامة' : 'إلغاء كتم الدردشة العامة',
        targetType: 'chat',
        targetId: null,
        targetName: 'الدردشة العامة',
        details: mutedAll ? 'تم تفعيل وضع الكتم العام' : 'تمت إعادة فتح الدردشة للجميع',
      },
      branch
    );
    broadcastChatEvent({ type: 'chat:mute:updated', settings }, branch);
    res.json({ settings });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث حالة إسكات الدردشة' });
  }
});

app.patch('/api/chat/settings', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    if (!canModerateChat(req.user)) {
      return res.status(403).json({ error: 'التحكم في صلاحيات الدردشة مخصص للرؤساء والمشرفين على الدردشة فقط' });
    }
    const body = req.body || {};
    const users = await listAllUsersForGroups(branch);
    const validIds = new Set(users.map((u) => u.id));
    const filterIds = (raw) => normalizeIdList(raw).filter((id) => validIds.has(id));
    const patch = {};
    if (body.mutedAll !== undefined) patch.mutedAll = Boolean(body.mutedAll);
    if (body.mutedUserIds !== undefined) patch.mutedUserIds = filterIds(body.mutedUserIds);
    if (body.allowedUserIds !== undefined) patch.allowedUserIds = filterIds(body.allowedUserIds);
    if (body.imageMode !== undefined) patch.imageMode = body.imageMode === 'selected' ? 'selected' : 'all';
    if (body.allowedImageUserIds !== undefined) patch.allowedImageUserIds = filterIds(body.allowedImageUserIds);
    if (body.deniedImageUserIds !== undefined) patch.deniedImageUserIds = filterIds(body.deniedImageUserIds);
    const settings = await updateChatSettings(patch, req.user.fullName, branch);
    const detailParts = [];
    if (body.mutedAll !== undefined) detailParts.push(settings.mutedAll ? 'كتم عام مفعّل' : 'الكلام متاح للجميع');
    if (body.mutedUserIds !== undefined) detailParts.push(`مكتومون: ${settings.mutedUserIds.length}`);
    if (body.allowedUserIds !== undefined) detailParts.push(`مسموح لهم بالكلام: ${settings.allowedUserIds.length}`);
    if (body.imageMode !== undefined) detailParts.push(settings.imageMode === 'selected' ? 'الصور لمحددين فقط' : 'الصور للجميع');
    if (body.allowedImageUserIds !== undefined || body.deniedImageUserIds !== undefined) {
      detailParts.push(`صلاحيات صور: +${settings.allowedImageUserIds.length} / -${settings.deniedImageUserIds.length}`);
    }
    await recordAuditLog(
      req.user,
      {
        category: 'chat',
        action: 'chat.settings',
        actionLabel: 'تحديث صلاحيات وإعدادات الدردشة',
        targetType: 'chat',
        targetId: null,
        targetName: 'الدردشة العامة',
        details: detailParts.join(' · ') || 'تحديث إعدادات الدردشة',
      },
      branch
    );
    broadcastChatEvent({ type: 'chat:settings:updated', settings }, branch);
    res.json({ settings });
  } catch {
    res.status(500).json({ error: 'تعذر تحديث إعدادات الدردشة' });
  }
});

app.post('/api/chat/read', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    if (branch === 'activity' && isExemptUnit(req.user)) {
      return res.json({ ok: true, newlyReadIds: [] });
    }
    const messageIds = normalizeIdList(req.body?.messageIds).slice(0, 150);
    if (messageIds.length === 0) return res.json({ ok: true, newlyReadIds: [] });
    const { newlyReadIds, readAt } = await markChatMessagesRead(branch, messageIds, {
      id: req.user.id,
      fullName: req.user.fullName,
      role: req.user.role,
    });
    if (newlyReadIds.length > 0) {
      broadcastChatModeratorsEvent(
        {
          type: 'chat:read',
          messageIds: newlyReadIds,
          reader: {
            userId: req.user.id,
            fullName: req.user.fullName,
            role: req.user.role,
            readAt,
          },
        },
        branch
      );
    }
    res.json({ ok: true, newlyReadIds });
  } catch {
    res.status(500).json({ error: 'تعذر تسجيل قراءة الرسائل' });
  }
});

// ===== مجموعات الطلاب وقائد كل مجموعة =====
const sanitizeGroupColor = (raw) =>
  ALLOWED_GROUP_COLORS.includes(String(raw || '')) ? String(raw) : 'teal';

const parseCleanGroupIdArray = (raw) => {
  if (!Array.isArray(raw)) return [];
  return Array.from(new Set(raw.map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0)));
};

function normalizeGroupMembersAndLeader(rawMembers, rawLeaderId) {
  const seen = new Set();
  const memberIds = [];
  for (const id of rawMembers || []) {
    const n = Number(id);
    if (Number.isInteger(n) && n > 0 && !seen.has(n)) {
      seen.add(n);
      memberIds.push(n);
    }
  }
  let leaderId =
    rawLeaderId !== null && rawLeaderId !== undefined && Number.isInteger(Number(rawLeaderId)) && Number(rawLeaderId) > 0
      ? Number(rawLeaderId)
      : null;
  if (leaderId !== null && !seen.has(leaderId)) {
    memberIds.unshift(leaderId);
  }
  return { memberIds, leaderId };
}

const mapPgStudentGroup = (r) => ({
  id: Number(r.id),
  name: String(r.name || ''),
  color: sanitizeGroupColor(r.color),
  leaderId: r.leader_id === null || r.leader_id === undefined ? null : Number(r.leader_id),
  memberIds: Array.isArray(r.member_ids)
    ? r.member_ids.map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0)
    : [],
  notes: String(r.notes || ''),
  createdById: Number(r.created_by_id || 1),
  createdByName: String(r.created_by_name || ''),
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
});

const getPgGroupsTable = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinic_groups' : b === 'system' ? 'system_groups' : 'student_groups';
};
const getPgGroupMissionsTable = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinic_group_missions' : b === 'system' ? 'system_group_missions' : 'group_missions';
};
const getPgGroupChatTable = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinic_group_chat_messages' : b === 'system' ? 'system_group_chat_messages' : 'group_chat_messages';
};
const getLocalGroupsKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinicStudentGroups' : b === 'system' ? 'systemStudentGroups' : 'studentGroups';
};
const getLocalGroupMissionsKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinicGroupMissions' : b === 'system' ? 'systemGroupMissions' : 'groupMissions';
};
const getLocalGroupChatKey = (branch = 'activity') => {
  const b = normalizeSystemBranch(branch);
  return b === 'clinic' ? 'clinicGroupChatMessages' : b === 'system' ? 'systemGroupChatMessages' : 'groupChatMessages';
};

async function listAllUsersForGroups(branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    const db = readLocal();
    return db[getLocalUsersKey(resolvedBranch)] || [];
  }
  const r = await getPool().query(`SELECT * FROM ${getPgUsersTable(resolvedBranch)} ORDER BY id ASC`);
  return r.rows.map(mapUser);
}

async function listStudentGroupsDb(branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    return readLocal()[getLocalGroupsKey(resolvedBranch)] || [];
  }
  const r = await getPool().query(`SELECT * FROM ${getPgGroupsTable(resolvedBranch)} ORDER BY id ASC`);
  return r.rows.map(mapPgStudentGroup);
}

app.get('/api/groups', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    if (branch === 'activity' && isExemptUnit(req.user)) {
      return res.json({ groups: [], studentsRoster: [] });
    }
    const [groups, allUsers] = await Promise.all([listStudentGroupsDb(branch), listAllUsersForGroups(branch)]);
    const studentsRoster = allUsers.map((u) => ({
      id: u.id,
      fullName: u.fullName,
      memberCode: u.memberCode,
      role: u.role,
      unit: u.unit,
      gradeOrDept: u.gradeOrDept || '',
      points: isSecondaryBranch(branch) ? 0 : Number(u.points || 0),
      isActive: Boolean(u.isActive),
    }));
    res.json({ groups, studentsRoster });
  } catch (err) {
    console.error('List groups error:', err);
    res.status(500).json({ error: 'تعذر جلب المجموعات' });
  }
});

app.post('/api/groups', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'إدارة وتقسيم المجموعات مخصصة للإدارة وأصحاب الصلاحية' });
    }
    const body = req.body || {};
    const name = String(body.name || '').trim().slice(0, 80);
    if (!name) return res.status(400).json({ error: 'يرجى إدخال اسم المجموعة' });

    const allUsers = await listAllUsersForGroups(branch);
    const validIds = new Set(allUsers.map((u) => u.id));
    const memberIdsRaw = parseCleanGroupIdArray(body.memberIds).filter((uid) => validIds.has(uid));
    const rawLeader =
      body.leaderId !== null && body.leaderId !== undefined && Number(body.leaderId) > 0
        ? Number(body.leaderId)
        : null;
    const leaderIdRaw = rawLeader && validIds.has(rawLeader) ? rawLeader : null;
    const norm = normalizeGroupMembersAndLeader(memberIdsRaw, leaderIdRaw);
    const color = sanitizeGroupColor(body.color);
    const notes = String(body.notes || '').trim().slice(0, 240);
    const claimed = new Set(norm.memberIds);

    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      const gKey = getLocalGroupsKey(branch);
      db[gKey] = Array.isArray(db[gKey]) ? db[gKey] : [];
      if (claimed.size > 0) {
        db[gKey] = db[gKey].map((g) => ({
          ...g,
          memberIds: g.memberIds.filter((uid) => !claimed.has(uid)),
          leaderId: g.leaderId !== null && claimed.has(g.leaderId) ? null : g.leaderId,
        }));
      }
      db.counters[gKey] = (db.counters[gKey] || 0) + 1;
      const group = {
        id: db.counters[gKey],
        name,
        color,
        leaderId: norm.leaderId,
        memberIds: norm.memberIds,
        notes,
        createdById: actor.id,
        createdByName: actor.fullName,
        createdAt: new Date().toISOString(),
      };
      db[gKey].push(group);
      writeLocal(db);
      await recordAuditLog(
        actor,
        {
          category: 'groups',
          action: 'group.create',
          actionLabel: 'إنشاء مجموعة',
          targetType: 'group',
          targetId: group.id,
          targetName: name,
          details: `عدد الأعضاء: ${norm.memberIds.length}`,
        },
        branch
      );
      return res.status(201).json({ group, groups: db[gKey] });
    }

    const p = getPool();
    const gTable = getPgGroupsTable(branch);
    if (claimed.size > 0) {
      const existing = await p.query(`SELECT * FROM ${gTable}`);
      for (const row of existing.rows) {
        const g = mapPgStudentGroup(row);
        const filtered = g.memberIds.filter((uid) => !claimed.has(uid));
        const nextLeader = g.leaderId !== null && claimed.has(g.leaderId) ? null : g.leaderId;
        if (filtered.length !== g.memberIds.length || nextLeader !== g.leaderId) {
          await p.query(`UPDATE ${gTable} SET member_ids = $1::jsonb, leader_id = $2 WHERE id = $3`, [
            JSON.stringify(filtered),
            nextLeader,
            g.id,
          ]);
        }
      }
    }
    const inserted = await p.query(
      `INSERT INTO ${gTable} (name, color, leader_id, member_ids, notes, created_by_id, created_by_name)
       VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7) RETURNING *`,
      [name, color, norm.leaderId, JSON.stringify(norm.memberIds), notes, actor.id, actor.fullName]
    );
    const group = mapPgStudentGroup(inserted.rows[0]);
    const groups = await listStudentGroupsDb(branch);
    await recordAuditLog(
      actor,
      {
        category: 'groups',
        action: 'group.create',
        actionLabel: 'إنشاء مجموعة',
        targetType: 'group',
        targetId: group.id,
        targetName: name,
        details: `عدد الأعضاء: ${norm.memberIds.length}`,
      },
      branch
    );
    res.status(201).json({ group, groups });
  } catch (err) {
    console.error('Create group error:', err);
    res.status(500).json({ error: 'تعذر إنشاء المجموعة' });
  }
});

app.post('/api/groups/auto-divide', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'تقسيم المجموعات مخصص للإدارة وأصحاب الصلاحية' });
    }
    const body = req.body || {};
    if (!Array.isArray(body.groups) || body.groups.length === 0 || body.groups.length > 30) {
      return res.status(400).json({ error: 'يرجى توفير مجموعة واحدة على الأقل للتقسيم (الحد الأقصى 30 مجموعة)' });
    }

    const allUsers = await listAllUsersForGroups(branch);
    const validIds = new Set(allUsers.map((u) => u.id));
    const assignedGlobally = new Set();
    const cleanBatch = body.groups.map((g, idx) => {
      const name = String(g?.name || '').trim().slice(0, 80) || `المجموعة ${idx + 1}`;
      const memberIds = parseCleanGroupIdArray(g?.memberIds).filter((uid) => {
        if (!validIds.has(uid) || assignedGlobally.has(uid)) return false;
        assignedGlobally.add(uid);
        return true;
      });
      const rawLeader =
        g?.leaderId !== null && g?.leaderId !== undefined && Number(g.leaderId) > 0
          ? Number(g.leaderId)
          : null;
      let leaderId = null;
      if (rawLeader && validIds.has(rawLeader)) {
        if (memberIds.includes(rawLeader)) {
          leaderId = rawLeader;
        } else if (!assignedGlobally.has(rawLeader)) {
          assignedGlobally.add(rawLeader);
          memberIds.unshift(rawLeader);
          leaderId = rawLeader;
        }
      }
      return {
        name,
        color: sanitizeGroupColor(g?.color),
        leaderId,
        memberIds,
        notes: String(g?.notes || '').trim().slice(0, 240),
      };
    });

    await ensureReady();
    const replaceExisting = Boolean(body.replaceExisting);
    if (!isNeon) {
      const db = readLocal();
      const gKey = getLocalGroupsKey(branch);
      const mKey = getLocalGroupMissionsKey(branch);
      const cKey = getLocalGroupChatKey(branch);
      db[gKey] = Array.isArray(db[gKey]) ? db[gKey] : [];
      if (replaceExisting) {
        db[gKey] = [];
        db[mKey] = [];
        db[cKey] = [];
      } else if (assignedGlobally.size > 0) {
        db[gKey] = db[gKey].map((g) => ({
          ...g,
          memberIds: g.memberIds.filter((uid) => !assignedGlobally.has(uid)),
          leaderId: g.leaderId !== null && assignedGlobally.has(g.leaderId) ? null : g.leaderId,
        }));
      }
      const now = new Date().toISOString();
      for (const g of cleanBatch) {
        db.counters[gKey] = (db.counters[gKey] || 0) + 1;
        db[gKey].push({
          id: db.counters[gKey],
          name: g.name,
          color: g.color,
          leaderId: g.leaderId,
          memberIds: g.memberIds,
          notes: g.notes,
          createdById: actor.id,
          createdByName: actor.fullName,
          createdAt: now,
        });
      }
      writeLocal(db);
      await recordAuditLog(
        actor,
        {
          category: 'groups',
          action: 'group.auto_divide',
          actionLabel: 'تقسيم تلقائي للمجموعات',
          targetType: 'group',
          targetId: null,
          targetName: `${cleanBatch.length} مجموعات`,
          details: replaceExisting ? 'استبدال المجموعات السابقة' : 'إضافة مجموعات جديدة',
        },
        branch
      );
      return res.status(201).json({ groups: db[gKey] });
    }

    const p = getPool();
    const gTable = getPgGroupsTable(branch);
    if (replaceExisting) {
      await p.query(`DELETE FROM ${gTable}`);
    } else if (assignedGlobally.size > 0) {
      const existing = await p.query(`SELECT * FROM ${gTable}`);
      for (const row of existing.rows) {
        const g = mapPgStudentGroup(row);
        const filtered = g.memberIds.filter((uid) => !assignedGlobally.has(uid));
        const nextLeader = g.leaderId !== null && assignedGlobally.has(g.leaderId) ? null : g.leaderId;
        if (filtered.length !== g.memberIds.length || nextLeader !== g.leaderId) {
          await p.query(`UPDATE ${gTable} SET member_ids = $1::jsonb, leader_id = $2 WHERE id = $3`, [
            JSON.stringify(filtered),
            nextLeader,
            g.id,
          ]);
        }
      }
    }
    for (const g of cleanBatch) {
      await p.query(
        `INSERT INTO ${gTable} (name, color, leader_id, member_ids, notes, created_by_id, created_by_name)
         VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7)`,
        [g.name, g.color, g.leaderId, JSON.stringify(g.memberIds), g.notes, actor.id, actor.fullName]
      );
    }
    const groups = await listStudentGroupsDb(branch);
    await recordAuditLog(
      actor,
      {
        category: 'groups',
        action: 'group.auto_divide',
        actionLabel: 'تقسيم تلقائي للمجموعات',
        targetType: 'group',
        targetId: null,
        targetName: `${cleanBatch.length} مجموعات`,
        details: replaceExisting ? 'استبدال المجموعات السابقة' : 'إضافة مجموعات جديدة',
      },
      branch
    );
    res.status(201).json({ groups });
  } catch (err) {
    console.error('Auto-divide groups error:', err);
    res.status(500).json({ error: 'تعذر حفظ تقسيم المجموعات' });
  }
});

app.patch('/api/groups/:id', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية تعديل المجموعات' });
    }
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة غير صالح' });
    }
    const body = req.body || {};
    const allUsers = await listAllUsersForGroups(branch);
    const validIds = new Set(allUsers.map((u) => u.id));

    let cleanName;
    if (body.name !== undefined) {
      cleanName = String(body.name).trim().slice(0, 80);
      if (!cleanName) return res.status(400).json({ error: 'لا يمكن ترك اسم المجموعة فارغاً' });
    }

    let cleanLeader;
    if (body.leaderId !== undefined) {
      if (body.leaderId === null || Number(body.leaderId) <= 0) {
        cleanLeader = null;
      } else {
        const lid = Number(body.leaderId);
        if (!validIds.has(lid)) return res.status(400).json({ error: 'العضو المختار كقائد غير موجود' });
        cleanLeader = lid;
      }
    }

    const cleanMembers = body.memberIds !== undefined
      ? parseCleanGroupIdArray(body.memberIds).filter((uid) => validIds.has(uid))
      : undefined;

    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      const gKey = getLocalGroupsKey(branch);
      db[gKey] = Array.isArray(db[gKey]) ? db[gKey] : [];
      const idx = db[gKey].findIndex((g) => g.id === id);
      if (idx === -1) return res.status(404).json({ error: 'المجموعة غير موجودة' });
      const current = db[gKey][idx];
      const nextMembersRaw = cleanMembers !== undefined ? cleanMembers : current.memberIds;
      let nextLeaderRaw = cleanLeader !== undefined ? cleanLeader : current.leaderId;
      if (cleanMembers !== undefined && cleanLeader === undefined && nextLeaderRaw !== null) {
        if (!nextMembersRaw.includes(nextLeaderRaw)) nextLeaderRaw = null;
      }
      const norm = normalizeGroupMembersAndLeader(nextMembersRaw, nextLeaderRaw);
      const claimed = new Set(norm.memberIds);
      db[gKey] = db[gKey].map((g, i) => {
        if (i === idx) {
          return {
            ...g,
            name: cleanName !== undefined ? cleanName : g.name,
            color: body.color !== undefined ? sanitizeGroupColor(body.color) : g.color,
            notes: body.notes !== undefined ? String(body.notes).trim().slice(0, 240) : g.notes,
            memberIds: norm.memberIds,
            leaderId: norm.leaderId,
          };
        }
        return {
          ...g,
          memberIds: g.memberIds.filter((uid) => !claimed.has(uid)),
          leaderId: g.leaderId !== null && claimed.has(g.leaderId) ? null : g.leaderId,
        };
      });
      writeLocal(db);
      return res.json({ group: db[gKey][idx], groups: db[gKey] });
    }

    const p = getPool();
    const gTable = getPgGroupsTable(branch);
    const existingRes = await p.query(`SELECT * FROM ${gTable} WHERE id = $1 LIMIT 1`, [id]);
    if (!existingRes.rows[0]) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    const current = mapPgStudentGroup(existingRes.rows[0]);
    const nextMembersRaw = cleanMembers !== undefined ? cleanMembers : current.memberIds;
    let nextLeaderRaw = cleanLeader !== undefined ? cleanLeader : current.leaderId;
    if (cleanMembers !== undefined && cleanLeader === undefined && nextLeaderRaw !== null) {
      if (!nextMembersRaw.includes(nextLeaderRaw)) nextLeaderRaw = null;
    }
    const norm = normalizeGroupMembersAndLeader(nextMembersRaw, nextLeaderRaw);
    const claimed = new Set(norm.memberIds);
    if (claimed.size > 0) {
      const others = await p.query(`SELECT * FROM ${gTable} WHERE id <> $1`, [id]);
      for (const row of others.rows) {
        const g = mapPgStudentGroup(row);
        const filtered = g.memberIds.filter((uid) => !claimed.has(uid));
        const nextLeader = g.leaderId !== null && claimed.has(g.leaderId) ? null : g.leaderId;
        if (filtered.length !== g.memberIds.length || nextLeader !== g.leaderId) {
          await p.query(`UPDATE ${gTable} SET member_ids = $1::jsonb, leader_id = $2 WHERE id = $3`, [
            JSON.stringify(filtered),
            nextLeader,
            g.id,
          ]);
        }
      }
    }
    const updatedRes = await p.query(
      `UPDATE ${gTable} SET name=$1, color=$2, leader_id=$3, member_ids=$4::jsonb, notes=$5
       WHERE id=$6 RETURNING *`,
      [
        cleanName !== undefined ? cleanName : current.name,
        body.color !== undefined ? sanitizeGroupColor(body.color) : current.color,
        norm.leaderId,
        JSON.stringify(norm.memberIds),
        body.notes !== undefined ? String(body.notes).trim().slice(0, 240) : current.notes,
        id,
      ]
    );
    const group = mapPgStudentGroup(updatedRes.rows[0]);
    const groups = await listStudentGroupsDb(branch);
    res.json({ group, groups });
  } catch (err) {
    console.error('Update group error:', err);
    res.status(500).json({ error: 'تعذر تحديث بيانات المجموعة' });
  }
});

app.post('/api/groups/:id/assign-student', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية نقل أو تعيين الأعضاء في المجموعات' });
    }
    const groupId = Number(req.params.id);
    const studentId = Number(req.body?.studentId);
    const makeLeader = Boolean(req.body?.makeLeader);
    if (!Number.isInteger(groupId) || groupId <= 0 || !Number.isInteger(studentId) || studentId <= 0) {
      return res.status(400).json({ error: 'بيانات المجموعة أو العضو غير صالحة' });
    }
    const targetUser = await findUserById(studentId, branch);
    if (!targetUser) return res.status(404).json({ error: 'العضو غير موجود' });

    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      const gKey = getLocalGroupsKey(branch);
      db[gKey] = Array.isArray(db[gKey]) ? db[gKey] : [];
      if (!db[gKey].some((g) => g.id === groupId)) {
        return res.status(404).json({ error: 'المجموعة غير موجودة' });
      }
      db[gKey] = db[gKey].map((g) => {
        if (g.id === groupId) {
          const nextMembers = g.memberIds.includes(studentId) ? g.memberIds : [...g.memberIds, studentId];
          return { ...g, memberIds: nextMembers, leaderId: makeLeader ? studentId : g.leaderId };
        }
        return {
          ...g,
          memberIds: g.memberIds.filter((uid) => uid !== studentId),
          leaderId: g.leaderId === studentId ? null : g.leaderId,
        };
      });
      writeLocal(db);
      return res.json({ groups: db[gKey] });
    }

    const p = getPool();
    const gTable = getPgGroupsTable(branch);
    const targetRes = await p.query(`SELECT * FROM ${gTable} WHERE id = $1 LIMIT 1`, [groupId]);
    if (!targetRes.rows[0]) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    const allRes = await p.query(`SELECT * FROM ${gTable}`);
    for (const row of allRes.rows) {
      const g = mapPgStudentGroup(row);
      if (g.id === groupId) {
        const nextMembers = g.memberIds.includes(studentId) ? g.memberIds : [...g.memberIds, studentId];
        const nextLeader = makeLeader ? studentId : g.leaderId;
        await p.query(`UPDATE ${gTable} SET member_ids = $1::jsonb, leader_id = $2 WHERE id = $3`, [
          JSON.stringify(nextMembers),
          nextLeader,
          g.id,
        ]);
      } else if (g.memberIds.includes(studentId) || g.leaderId === studentId) {
        const filtered = g.memberIds.filter((uid) => uid !== studentId);
        const nextLeader = g.leaderId === studentId ? null : g.leaderId;
        await p.query(`UPDATE ${gTable} SET member_ids = $1::jsonb, leader_id = $2 WHERE id = $3`, [
          JSON.stringify(filtered),
          nextLeader,
          g.id,
        ]);
      }
    }
    const groups = await listStudentGroupsDb(branch);
    res.json({ groups });
  } catch (err) {
    console.error('Assign student to group error:', err);
    res.status(500).json({ error: 'تعذر إضافة العضو للمجموعة' });
  }
});

app.post('/api/groups/:id/remove-student', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية إزالة الأعضاء من المجموعات' });
    }
    const groupId = Number(req.params.id);
    const studentId = Number(req.body?.studentId);
    if (!Number.isInteger(groupId) || groupId <= 0 || !Number.isInteger(studentId) || studentId <= 0) {
      return res.status(400).json({ error: 'بيانات المجموعة أو العضو غير صالحة' });
    }

    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      const gKey = getLocalGroupsKey(branch);
      db[gKey] = Array.isArray(db[gKey]) ? db[gKey] : [];
      const idx = db[gKey].findIndex((g) => g.id === groupId);
      if (idx === -1) return res.status(404).json({ error: 'المجموعة غير موجودة' });
      const g = db[gKey][idx];
      db[gKey][idx] = {
        ...g,
        memberIds: g.memberIds.filter((uid) => uid !== studentId),
        leaderId: g.leaderId === studentId ? null : g.leaderId,
      };
      writeLocal(db);
      return res.json({ groups: db[gKey] });
    }

    const p = getPool();
    const gTable = getPgGroupsTable(branch);
    const targetRes = await p.query(`SELECT * FROM ${gTable} WHERE id = $1 LIMIT 1`, [groupId]);
    if (!targetRes.rows[0]) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    const g = mapPgStudentGroup(targetRes.rows[0]);
    const filtered = g.memberIds.filter((uid) => uid !== studentId);
    const nextLeader = g.leaderId === studentId ? null : g.leaderId;
    await p.query(`UPDATE ${gTable} SET member_ids = $1::jsonb, leader_id = $2 WHERE id = $3`, [
      JSON.stringify(filtered),
      nextLeader,
      groupId,
    ]);
    const groups = await listStudentGroupsDb(branch);
    res.json({ groups });
  } catch (err) {
    console.error('Remove student from group error:', err);
    res.status(500).json({ error: 'تعذر إزالة العضو من المجموعة' });
  }
});

app.delete('/api/groups/:id', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'ليس لديك صلاحية حذف المجموعات' });
    }
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة غير صالح' });
    }

    await ensureReady();
    if (!isNeon) {
      const db = readLocal();
      const gKey = getLocalGroupsKey(branch);
      const mKey = getLocalGroupMissionsKey(branch);
      const cKey = getLocalGroupChatKey(branch);
      db[gKey] = Array.isArray(db[gKey]) ? db[gKey] : [];
      const target = db[gKey].find((g) => g.id === id);
      const prev = db[gKey].length;
      db[gKey] = db[gKey].filter((g) => g.id !== id);
      if (db[gKey].length === prev) return res.status(404).json({ error: 'المجموعة غير موجودة' });
      db[mKey] = (db[mKey] || []).filter((m) => m.groupId !== id);
      db[cKey] = (db[cKey] || []).filter((c) => c.groupId !== id);
      writeLocal(db);
      await recordAuditLog(
        actor,
        {
          category: 'groups',
          action: 'group.delete',
          actionLabel: 'حذف مجموعة',
          targetType: 'group',
          targetId: id,
          targetName: target ? target.name : `مجموعة #${id}`,
          details: target ? `عدد الأعضاء قبل الحذف: ${target.memberIds.length}` : 'تم حذف المجموعة',
        },
        branch
      );
      return res.json({ ok: true, groups: db[gKey] });
    }

    const gTable = getPgGroupsTable(branch);
    const existing = await getPool().query(`SELECT name, member_ids FROM ${gTable} WHERE id = $1 LIMIT 1`, [id]);
    const r = await getPool().query(`DELETE FROM ${gTable} WHERE id = $1`, [id]);
    if ((r.rowCount ?? 0) === 0) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    const groups = await listStudentGroupsDb(branch);
    await recordAuditLog(
      actor,
      {
        category: 'groups',
        action: 'group.delete',
        actionLabel: 'حذف مجموعة',
        targetType: 'group',
        targetId: id,
        targetName: existing.rows[0] ? existing.rows[0].name : `مجموعة #${id}`,
        details: 'تم حذف المجموعة',
      },
      branch
    );
    res.json({ ok: true, groups });
  } catch (err) {
    console.error('Delete group error:', err);
    res.status(500).json({ error: 'تعذر حذف المجموعة' });
  }
});

// ===== مهام ومبادرات المجموعات + شات كل مجموعة =====
const mapPgGroupMission = (r) => ({
  id: Number(r.id),
  groupId: Number(r.group_id),
  kind: String(r.kind || '') === 'initiative' ? 'initiative' : 'mission',
  title: String(r.title || ''),
  details: String(r.details || ''),
  dueDate: String(r.due_date || ''),
  priority: String(r.priority || '') === 'high' ? 'high' : 'normal',
  status: ['pending', 'in_progress', 'completed'].includes(String(r.status || '')) ? String(r.status) : 'pending',
  createdById: Number(r.created_by_id || 0),
  createdByName: String(r.created_by_name || ''),
  updatedByName: String(r.updated_by_name || ''),
  createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
});

const mapPgGroupChatMessage = (r) => {
  let replyTo = null;
  if (r.reply_to) {
    try {
      const obj = typeof r.reply_to === 'string' ? JSON.parse(r.reply_to) : r.reply_to;
      if (obj && Number.isFinite(Number(obj.id))) {
        replyTo = {
          id: Number(obj.id),
          senderName: String(obj.senderName || ''),
          snippet: String(obj.snippet || ''),
        };
      }
    } catch { replyTo = null; }
  }
  return {
    id: Number(r.id),
    groupId: Number(r.group_id),
    senderId: Number(r.sender_id),
    senderName: String(r.sender_name || ''),
    senderRole: String(r.sender_role || 'member'),
    senderIsSupreme: Boolean(r.sender_is_supreme),
    senderIsLeader: Boolean(r.sender_is_leader),
    text: String(r.text_content || ''),
    imageData: r.image_data ? String(r.image_data) : null,
    replyTo,
    createdAt: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString(),
  };
};

async function findStudentGroupByIdDb(id, branch = 'activity') {
  await ensureReady();
  const resolvedBranch = normalizeSystemBranch(branch);
  if (!isNeon) {
    return (readLocal()[getLocalGroupsKey(resolvedBranch)] || []).find((g) => g.id === id) || null;
  }
  const r = await getPool().query(`SELECT * FROM ${getPgGroupsTable(resolvedBranch)} WHERE id = $1 LIMIT 1`, [id]);
  return r.rows[0] ? mapPgStudentGroup(r.rows[0]) : null;
}

app.get('/api/groups/:id/missions', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const groupId = Number(req.params.id);
    if (!Number.isInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    if (!canAccessGroup(req.user, group)) {
      return res.status(403).json({ error: 'هذا القسم متاح للإدارة وأعضاء هذه المجموعة فقط' });
    }
    if (!isNeon) {
      const missions = (readLocal()[getLocalGroupMissionsKey(branch)] || [])
        .filter((m) => m.groupId === groupId)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return res.json({ missions });
    }
    const r = await getPool().query(`SELECT * FROM ${getPgGroupMissionsTable(branch)} WHERE group_id = $1 ORDER BY id DESC`, [groupId]);
    res.json({ missions: r.rows.map(mapPgGroupMission) });
  } catch (err) {
    console.error('List group missions error:', err);
    res.status(500).json({ error: 'تعذر جلب مهام ومبادرات المجموعة' });
  }
});

app.post('/api/groups/:id/missions', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'إرسال المهام والمبادرات للمجموعات مخصص للإدارة فقط' });
    }
    const groupId = Number(req.params.id);
    if (!Number.isInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });

    const body = req.body || {};
    const title = String(body.title || '').trim().slice(0, 140);
    if (!title) return res.status(400).json({ error: 'يرجى كتابة عنوان المهمة أو المبادرة' });
    const kind = body.kind === 'initiative' ? 'initiative' : 'mission';
    const priority = body.priority === 'high' ? 'high' : 'normal';
    const details = String(body.details || '').trim().slice(0, 1200);
    const dueDate = String(body.dueDate || '').trim().slice(0, 40);

    let mission;
    if (!isNeon) {
      const db = readLocal();
      const mKey = getLocalGroupMissionsKey(branch);
      db[mKey] = Array.isArray(db[mKey]) ? db[mKey] : [];
      db.counters[mKey] = (db.counters[mKey] || 0) + 1;
      mission = {
        id: db.counters[mKey],
        groupId,
        kind,
        title,
        details,
        dueDate,
        priority,
        status: 'pending',
        createdById: actor.id,
        createdByName: actor.fullName,
        updatedByName: '',
        createdAt: new Date().toISOString(),
      };
      db[mKey].push(mission);
      writeLocal(db);
    } else {
      const r = await getPool().query(
        `INSERT INTO ${getPgGroupMissionsTable(branch)} (group_id, kind, title, details, due_date, priority, status, created_by_id, created_by_name, updated_by_name)
         VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,$8,'') RETURNING *`,
        [groupId, kind, title, details, dueDate, priority, actor.id, actor.fullName]
      );
      mission = mapPgGroupMission(r.rows[0]);
    }
    broadcastGroupChatEvent(group, { type: 'groupMission:created', groupId, mission }, branch);
    res.status(201).json({ mission });
  } catch (err) {
    console.error('Create group mission error:', err);
    res.status(500).json({ error: 'تعذر إرسال المهمة أو المبادرة للمجموعة' });
  }
});

app.patch('/api/groups/:id/missions/:missionId', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    const groupId = Number(req.params.id);
    const missionId = Number(req.params.missionId);
    if (!Number.isInteger(groupId) || groupId <= 0 || !Number.isInteger(missionId) || missionId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة أو المهمة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    if (!canManageGroups(actor) && group.leaderId !== actor.id) {
      return res.status(403).json({ error: 'تحديث حالة التنفيذ متاح لقائد المجموعة أو الإدارة فقط' });
    }
    const status = String(req.body?.status || '');
    if (!['pending', 'in_progress', 'completed'].includes(status)) {
      return res.status(400).json({ error: 'حالة المهمة غير صالحة' });
    }

    let mission = null;
    if (!isNeon) {
      const db = readLocal();
      const mKey = getLocalGroupMissionsKey(branch);
      db[mKey] = Array.isArray(db[mKey]) ? db[mKey] : [];
      const idx = db[mKey].findIndex((m) => m.id === missionId && m.groupId === groupId);
      if (idx === -1) return res.status(404).json({ error: 'المهمة أو المبادرة غير موجودة' });
      db[mKey][idx] = { ...db[mKey][idx], status, updatedByName: actor.fullName };
      mission = db[mKey][idx];
      writeLocal(db);
    } else {
      const r = await getPool().query(
        `UPDATE ${getPgGroupMissionsTable(branch)} SET status = $1, updated_by_name = $2 WHERE id = $3 AND group_id = $4 RETURNING *`,
        [status, actor.fullName, missionId, groupId]
      );
      if (!r.rows[0]) return res.status(404).json({ error: 'المهمة أو المبادرة غير موجودة' });
      mission = mapPgGroupMission(r.rows[0]);
    }
    broadcastGroupChatEvent(group, { type: 'groupMission:updated', groupId, mission }, branch);
    res.json({ mission });
  } catch (err) {
    console.error('Update group mission error:', err);
    res.status(500).json({ error: 'تعذر تحديث حالة المهمة' });
  }
});

app.delete('/api/groups/:id/missions/:missionId', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    if (!canManageGroups(actor)) {
      return res.status(403).json({ error: 'حذف مهام ومبادرات المجموعة مخصص للإدارة فقط' });
    }
    const groupId = Number(req.params.id);
    const missionId = Number(req.params.missionId);
    if (!Number.isInteger(groupId) || groupId <= 0 || !Number.isInteger(missionId) || missionId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة أو المهمة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    if (!isNeon) {
      const db = readLocal();
      const mKey = getLocalGroupMissionsKey(branch);
      db[mKey] = Array.isArray(db[mKey]) ? db[mKey] : [];
      const prev = db[mKey].length;
      db[mKey] = db[mKey].filter((m) => !(m.id === missionId && m.groupId === groupId));
      if (db[mKey].length === prev) return res.status(404).json({ error: 'المهمة أو المبادرة غير موجودة' });
      writeLocal(db);
    } else {
      const r = await getPool().query(`DELETE FROM ${getPgGroupMissionsTable(branch)} WHERE id = $1 AND group_id = $2`, [missionId, groupId]);
      if ((r.rowCount ?? 0) === 0) return res.status(404).json({ error: 'المهمة أو المبادرة غير موجودة' });
    }
    broadcastGroupChatEvent(group, { type: 'groupMission:deleted', groupId, missionId }, branch);
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete group mission error:', err);
    res.status(500).json({ error: 'تعذر حذف المهمة أو المبادرة' });
  }
});

app.get('/api/groups/:id/chat', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const groupId = Number(req.params.id);
    if (!Number.isInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    if (!canAccessGroup(req.user, group)) {
      return res.status(403).json({ error: 'دردشة المجموعة خاصة بأعضائها وقائدها والإدارة فقط' });
    }
    if (!isNeon) {
      const messages = (readLocal()[getLocalGroupChatKey(branch)] || [])
        .filter((m) => m.groupId === groupId)
        .sort((a, b) => a.id - b.id)
        .slice(-150);
      return res.json({ messages });
    }
    const r = await getPool().query(
      `SELECT * FROM (SELECT * FROM ${getPgGroupChatTable(branch)} WHERE group_id = $1 ORDER BY id DESC LIMIT 150) sub ORDER BY id ASC`,
      [groupId]
    );
    res.json({ messages: r.rows.map(mapPgGroupChatMessage) });
  } catch (err) {
    console.error('List group chat error:', err);
    res.status(500).json({ error: 'تعذر تحميل دردشة المجموعة' });
  }
});

app.post('/api/groups/:id/chat', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    const groupId = Number(req.params.id);
    if (!Number.isInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });
    if (!canAccessGroup(actor, group)) {
      return res.status(403).json({ error: 'دردشة المجموعة خاصة بأعضائها وقائدها والإدارة فقط' });
    }

    const body = req.body || {};
    const text = String(body.text || '').trim().slice(0, 1500);
    let imageData = null;
    if (typeof body.imageData === 'string' && body.imageData.trim()) {
      const candidate = body.imageData.trim();
      if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(candidate)) {
        return res.status(400).json({ error: 'صيغة الصورة غير مدعومة (يرجى رفع PNG أو JPG أو WebP)' });
      }
      if (candidate.length > MAX_CHAT_IMAGE_CHARS) {
        return res.status(400).json({ error: 'حجم الصورة كبير جداً بعد الضغط، يرجى اختيار صورة أصغر' });
      }
      imageData = candidate;
    }
    if (!text && !imageData) {
      return res.status(400).json({ error: 'يرجى كتابة رسالة أو إرفاق صورة قبل الإرسال' });
    }

    let replyTo = null;
    if (body.replyTo && Number.isFinite(Number(body.replyTo.id))) {
      replyTo = {
        id: Number(body.replyTo.id),
        senderName: String(body.replyTo.senderName || '').trim().slice(0, 80) || 'عضو',
        snippet: String(body.replyTo.snippet || '').trim().slice(0, 140) || 'صورة مرفقة',
      };
    }

    let message;
    if (!isNeon) {
      const db = readLocal();
      const cKey = getLocalGroupChatKey(branch);
      db[cKey] = Array.isArray(db[cKey]) ? db[cKey] : [];
      db.counters[cKey] = (db.counters[cKey] || 0) + 1;
      message = {
        id: db.counters[cKey],
        groupId,
        senderId: actor.id,
        senderName: actor.fullName,
        senderRole: actor.role,
        senderIsSupreme: isSupremePresident(actor),
        senderIsLeader: group.leaderId === actor.id,
        text,
        imageData,
        replyTo,
        createdAt: new Date().toISOString(),
      };
      db[cKey].push(message);
      if (db[cKey].length > 1500) {
        db[cKey] = db[cKey].slice(-1500);
      }
      writeLocal(db);
    } else {
      const r = await getPool().query(
        `INSERT INTO ${getPgGroupChatTable(branch)} (group_id, sender_id, sender_name, sender_role, sender_is_supreme, sender_is_leader, text_content, image_data, reply_to)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) RETURNING *`,
        [groupId, actor.id, actor.fullName, actor.role, isSupremePresident(actor), group.leaderId === actor.id, text, imageData, replyTo ? JSON.stringify(replyTo) : null]
      );
      message = mapPgGroupChatMessage(r.rows[0]);
    }
    broadcastGroupChatEvent(group, { type: 'groupChat:message:created', groupId, message }, branch);
    res.status(201).json({ message });
  } catch (err) {
    console.error('Send group chat error:', err);
    res.status(500).json({ error: 'تعذر إرسال الرسالة في دردشة المجموعة' });
  }
});

app.delete('/api/groups/:id/chat/:msgId', requireAuth, async (req, res) => {
  try {
    const branch = req.authBranch || 'activity';
    const actor = req.user;
    const groupId = Number(req.params.id);
    const msgId = Number(req.params.msgId);
    if (!Number.isInteger(groupId) || groupId <= 0 || !Number.isInteger(msgId) || msgId <= 0) {
      return res.status(400).json({ error: 'معرف المجموعة أو الرسالة غير صالح' });
    }
    const group = await findStudentGroupByIdDb(groupId, branch);
    if (!group) return res.status(404).json({ error: 'المجموعة غير موجودة' });

    let existing = null;
    if (!isNeon) {
      existing = (readLocal()[getLocalGroupChatKey(branch)] || []).find((m) => m.id === msgId && m.groupId === groupId) || null;
    } else {
      const r = await getPool().query(`SELECT * FROM ${getPgGroupChatTable(branch)} WHERE id = $1 AND group_id = $2 LIMIT 1`, [msgId, groupId]);
      existing = r.rows[0] ? mapPgGroupChatMessage(r.rows[0]) : null;
    }
    if (!existing) return res.status(404).json({ error: 'الرسالة غير موجودة' });
    if (existing.senderId !== actor.id && !canManageGroups(actor) && group.leaderId !== actor.id) {
      return res.status(403).json({ error: 'لا تملك صلاحية حذف هذه الرسالة' });
    }
    if (!isNeon) {
      const db = readLocal();
      const cKey = getLocalGroupChatKey(branch);
      db[cKey] = (db[cKey] || []).filter((m) => !(m.id === msgId && m.groupId === groupId));
      writeLocal(db);
    } else {
      await getPool().query(`DELETE FROM ${getPgGroupChatTable(branch)} WHERE id = $1 AND group_id = $2`, [msgId, groupId]);
    }
    broadcastGroupChatEvent(group, { type: 'groupChat:message:deleted', groupId, msgId }, branch);
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete group chat error:', err);
    res.status(500).json({ error: 'تعذر حذف الرسالة' });
  }
});

// ==================== STUDENT WARNINGS (تحذيرات الإدارة للطلاب) ====================

const mapStudentWarning = (row) => {
  const sev = String(row.severity || 'warning');
  const st = String(row.status || 'active');
  return {
    id: Number(row.id),
    studentId: Number(row.student_id),
    studentName: String(row.student_name || ''),
    studentCode: String(row.student_code || ''),
    unit: String(row.unit || 'general'),
    severity: sev === 'notice' || sev === 'final' ? sev : 'warning',
    reason: String(row.reason || ''),
    requiredAction: String(row.required_action || ''),
    hasModificationPeriod: Boolean(row.has_modification_period),
    modificationDeadline: row.modification_deadline ? String(row.modification_deadline) : null,
    status: st === 'resolved' ? 'resolved' : 'active',
    studentAcknowledged: Boolean(row.student_acknowledged),
    acknowledgedAt: row.acknowledged_at ? String(row.acknowledged_at) : null,
    studentResponse: String(row.student_response || ''),
    issuedById: Number(row.issued_by_id || 0),
    issuedByName: String(row.issued_by_name || ''),
    issuedByRole: String(row.issued_by_role || 'president'),
    resolvedByName: row.resolved_by_name ? String(row.resolved_by_name) : null,
    resolvedAt: row.resolved_at ? String(row.resolved_at) : null,
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : new Date().toISOString(),
  };
};

app.get('/api/warnings', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const user = req.user;
    const sysSettings = await getSystemSettingsSafe();
    if (isExemptUnit(user) || isBroadcastRestrictedMember(user, sysSettings)) {
      return res.json({ warnings: [] });
    }
    const canViewAll =
      canManageWarnings(user) ||
      hasPerm(user, 'manage_reports') ||
      hasPerm(user, 'view_monitoring');
    if (!isNeon) {
      const list = readLocal().studentWarnings || [];
      const warnings = canViewAll ? list : list.filter((w) => w.studentId === user.id);
      return res.json({ warnings: [...warnings].sort((a, b) => b.id - a.id) });
    }
    const r = canViewAll
      ? await getPool().query('SELECT * FROM student_warnings ORDER BY id DESC')
      : await getPool().query('SELECT * FROM student_warnings WHERE student_id = $1 ORDER BY id DESC', [user.id]);
    res.json({ warnings: r.rows.map(mapStudentWarning) });
  } catch (err) {
    console.error('List warnings error:', err);
    res.status(500).json({ error: 'تعذر جلب التحذيرات الإدارية' });
  }
});

app.post('/api/warnings', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!canManageWarnings(actor)) {
      return res.status(403).json({ error: 'إصدار التحذيرات للطلاب يتطلب صلاحية الانضباط أو التوجيهات' });
    }
    const body = req.body || {};
    const studentId = Number(body.studentId);
    const reason = String(body.reason || '').trim().slice(0, 600);
    const requiredAction = String(body.requiredAction || '').trim().slice(0, 500);
    const severity = body.severity === 'notice' || body.severity === 'final' ? body.severity : 'warning';
    const hasModPeriod = Boolean(body.hasModificationPeriod);
    const rawDeadline = String(body.modificationDeadline || '').trim();

    if (!Number.isInteger(studentId) || studentId <= 0) {
      return res.status(400).json({ error: 'يرجى اختيار الطالب المراد توجيه التحذير إليه' });
    }
    if (!reason) {
      return res.status(400).json({ error: 'يرجى كتابة سبب التحذير بوضوح' });
    }
    let finalDeadline = null;
    if (hasModPeriod) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(rawDeadline)) {
        return res.status(400).json({ error: 'يرجى تحديد تاريخ انتهاء مدة التعديل بصيغة صحيحة' });
      }
      finalDeadline = rawDeadline;
    }

    const target = await findUserById(studentId);
    if (!target) return res.status(404).json({ error: 'الطالب المحدد غير موجود' });
    if (isSupremePresident(target)) {
      return res.status(403).json({ error: 'لا يمكن توجيه تحذير لحساب القيادة العليا' });
    }

    let warning;
    if (!isNeon) {
      const db = readLocal();
      db.counters.studentWarnings = (db.counters.studentWarnings || 0) + 1;
      db.studentWarnings = Array.isArray(db.studentWarnings) ? db.studentWarnings : [];
      warning = {
        id: db.counters.studentWarnings,
        studentId: target.id,
        studentName: target.fullName,
        studentCode: target.memberCode,
        unit: target.unit,
        severity,
        reason,
        requiredAction,
        hasModificationPeriod: hasModPeriod,
        modificationDeadline: finalDeadline,
        status: 'active',
        studentAcknowledged: false,
        acknowledgedAt: null,
        studentResponse: '',
        issuedById: actor.id,
        issuedByName: actor.fullName,
        issuedByRole: actor.role,
        resolvedByName: null,
        resolvedAt: null,
        createdAt: new Date().toISOString(),
      };
      db.studentWarnings.unshift(warning);
      writeLocal(db);
    } else {
      const r = await getPool().query(
        `INSERT INTO student_warnings (
           student_id, student_name, student_code, unit, severity, reason, required_action,
           has_modification_period, modification_deadline, status, student_acknowledged,
           acknowledged_at, student_response, issued_by_id, issued_by_name, issued_by_role,
           resolved_by_name, resolved_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',FALSE,NULL,'',$10,$11,$12,NULL,NULL)
         RETURNING *`,
        [
          target.id,
          target.fullName,
          target.memberCode,
          target.unit,
          severity,
          reason,
          requiredAction,
          hasModPeriod,
          finalDeadline,
          actor.id,
          actor.fullName,
          actor.role,
        ]
      );
      warning = mapStudentWarning(r.rows[0]);
    }

    await recordAuditLog(actor, {
      category: 'points',
      action: 'warning.create',
      actionLabel: 'إصدار تحذير إداري لطالب',
      targetType: 'user',
      targetId: target.id,
      targetName: target.fullName,
      details: `الدرجة: ${severity} · السبب: ${reason}${finalDeadline ? ` · مهلة التعديل حتى: ${finalDeadline}` : ' · بدون مهلة تعديل'}`,
    });

    res.status(201).json({ warning });
  } catch (err) {
    console.error('Create warning error:', err);
    res.status(500).json({ error: 'تعذر إصدار التحذير للطالب' });
  }
});

app.patch('/api/warnings/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'معرف التحذير غير صالح' });
    }
    const body = req.body || {};

    let existing = null;
    if (!isNeon) {
      existing = (readLocal().studentWarnings || []).find((w) => w.id === id) || null;
    } else {
      const r = await getPool().query('SELECT * FROM student_warnings WHERE id = $1 LIMIT 1', [id]);
      existing = r.rows[0] ? mapStudentWarning(r.rows[0]) : null;
    }
    if (!existing) return res.status(404).json({ error: 'التحذير غير موجود' });

    if (body.acknowledge === true) {
      if (existing.studentId !== actor.id && !canManageWarnings(actor)) {
        return res.status(403).json({ error: 'لا يمكنك تأكيد الاطلاع على تحذير يخص طالباً آخر' });
      }
      const now = new Date().toISOString();
      const cleanResp = String(body.studentResponse || '').trim().slice(0, 500);
      if (!isNeon) {
        const db = readLocal();
        const idx = (db.studentWarnings || []).findIndex((w) => w.id === id);
        if (idx === -1) return res.status(404).json({ error: 'التحذير غير موجود' });
        db.studentWarnings[idx] = {
          ...db.studentWarnings[idx],
          studentAcknowledged: true,
          acknowledgedAt: db.studentWarnings[idx].acknowledgedAt || now,
          studentResponse: cleanResp || db.studentWarnings[idx].studentResponse,
        };
        writeLocal(db);
        return res.json({ warning: db.studentWarnings[idx] });
      }
      const r = await getPool().query(
        `UPDATE student_warnings
         SET student_acknowledged = TRUE,
             acknowledged_at = COALESCE(acknowledged_at, $1),
             student_response = CASE WHEN $2 <> '' THEN $2 ELSE student_response END
         WHERE id = $3
         RETURNING *`,
        [now, cleanResp, id]
      );
      return res.json({ warning: mapStudentWarning(r.rows[0]) });
    }

    if (!canManageWarnings(actor)) {
      return res.status(403).json({ error: 'تعديل أو إغلاق التحذيرات مخصص للإدارة فقط' });
    }

    const next = { ...existing };
    if (body.severity === 'notice' || body.severity === 'warning' || body.severity === 'final') {
      next.severity = body.severity;
    }
    if (body.reason !== undefined && String(body.reason).trim()) {
      next.reason = String(body.reason).trim().slice(0, 600);
    }
    if (body.requiredAction !== undefined) {
      next.requiredAction = String(body.requiredAction).trim().slice(0, 500);
    }
    if (body.hasModificationPeriod !== undefined) {
      next.hasModificationPeriod = Boolean(body.hasModificationPeriod);
      if (!next.hasModificationPeriod) {
        next.modificationDeadline = null;
      } else if (body.modificationDeadline && /^\d{4}-\d{2}-\d{2}$/.test(String(body.modificationDeadline).trim())) {
        next.modificationDeadline = String(body.modificationDeadline).trim();
      }
    } else if (body.modificationDeadline !== undefined) {
      if (body.modificationDeadline && /^\d{4}-\d{2}-\d{2}$/.test(String(body.modificationDeadline).trim())) {
        next.hasModificationPeriod = true;
        next.modificationDeadline = String(body.modificationDeadline).trim();
      } else if (body.modificationDeadline === null) {
        next.hasModificationPeriod = false;
        next.modificationDeadline = null;
      }
    }
    if (body.status === 'resolved' || body.status === 'active') {
      next.status = body.status;
      if (body.status === 'resolved') {
        next.resolvedByName = actor.fullName;
        next.resolvedAt = new Date().toISOString();
      } else {
        next.resolvedByName = null;
        next.resolvedAt = null;
      }
    }

    if (!isNeon) {
      const db = readLocal();
      const idx = (db.studentWarnings || []).findIndex((w) => w.id === id);
      if (idx === -1) return res.status(404).json({ error: 'التحذير غير موجود' });
      db.studentWarnings[idx] = next;
      writeLocal(db);
    } else {
      const r = await getPool().query(
        `UPDATE student_warnings
         SET severity = $1,
             reason = $2,
             required_action = $3,
             has_modification_period = $4,
             modification_deadline = $5,
             status = $6,
             resolved_by_name = $7,
             resolved_at = $8
         WHERE id = $9
         RETURNING *`,
        [
          next.severity,
          next.reason,
          next.requiredAction,
          next.hasModificationPeriod,
          next.modificationDeadline,
          next.status,
          next.resolvedByName,
          next.resolvedAt,
          id,
        ]
      );
      Object.assign(next, mapStudentWarning(r.rows[0]));
    }

    await recordAuditLog(actor, {
      category: 'points',
      action: next.status === 'resolved' ? 'warning.resolve' : 'warning.update',
      actionLabel: next.status === 'resolved' ? 'إغلاق تحذير إداري بعد التعديل' : 'تحديث تحذير إداري',
      targetType: 'user',
      targetId: next.studentId,
      targetName: next.studentName,
      details: `السبب: ${next.reason} · الحالة: ${next.status}`,
    });

    res.json({ warning: next });
  } catch (err) {
    console.error('Update warning error:', err);
    res.status(500).json({ error: 'تعذر تحديث التحذير الإداري' });
  }
});

app.delete('/api/warnings/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!canManageWarnings(actor)) {
      return res.status(403).json({ error: 'حذف التحذيرات مخصص للإدارة فقط' });
    }
    const id = Number(req.params.id);
    let existing = null;
    if (!isNeon) {
      const db = readLocal();
      existing = (db.studentWarnings || []).find((w) => w.id === id) || null;
      if (!existing) return res.status(404).json({ error: 'التحذير غير موجود' });
      db.studentWarnings = (db.studentWarnings || []).filter((w) => w.id !== id);
      writeLocal(db);
    } else {
      const r = await getPool().query('SELECT * FROM student_warnings WHERE id = $1 LIMIT 1', [id]);
      existing = r.rows[0] ? mapStudentWarning(r.rows[0]) : null;
      if (!existing) return res.status(404).json({ error: 'التحذير غير موجود' });
      await getPool().query('DELETE FROM student_warnings WHERE id = $1', [id]);
    }
    await recordAuditLog(actor, {
      category: 'points',
      action: 'warning.delete',
      actionLabel: 'حذف تحذير إداري',
      targetType: 'user',
      targetId: existing.studentId,
      targetName: existing.studentName,
      details: `السبب المحذوف: ${existing.reason}`,
    });
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete warning error:', err);
    res.status(500).json({ error: 'تعذر حذف التحذير' });
  }
});

// ===== فرق الإذاعة المدرسية =====
const ALLOWED_BROADCAST_TEAM_ROLES = [
  'intro',
  'quran',
  'hadith',
  'morningWord',
  'didYouKnow',
  'closing',
  'presenter',
  'backup',
];

function normalizeBroadcastTeamMembersAndLeader(rawMembers, rawLeader) {
  const cleanLeader =
    rawLeader !== null && rawLeader !== undefined && Number.isInteger(Number(rawLeader)) && Number(rawLeader) > 0
      ? Number(rawLeader)
      : null;
  const seen = new Set();
  const members = [];
  if (Array.isArray(rawMembers)) {
    for (const item of rawMembers) {
      if (!item || typeof item !== 'object') continue;
      const uid = Number(item.userId);
      if (!Number.isInteger(uid) || uid <= 0 || seen.has(uid)) continue;
      seen.add(uid);
      const rk = String(item.roleKey || 'presenter');
      members.push({
        userId: uid,
        roleKey: ALLOWED_BROADCAST_TEAM_ROLES.includes(rk) ? rk : 'presenter',
      });
    }
  }
  if (cleanLeader !== null && !seen.has(cleanLeader)) {
    members.unshift({ userId: cleanLeader, roleKey: 'presenter' });
  }
  return { members, leaderId: cleanLeader };
}

function parseCleanBroadcastTeamMembers(raw, validIds) {
  if (!Array.isArray(raw)) return [];
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const uid = Number(item.userId);
    if (!Number.isInteger(uid) || uid <= 0 || !validIds.has(uid) || seen.has(uid)) continue;
    seen.add(uid);
    const rk = String(item.roleKey || 'presenter');
    out.push({
      userId: uid,
      roleKey: ALLOWED_BROADCAST_TEAM_ROLES.includes(rk) ? rk : 'presenter',
    });
  }
  return out;
}

function mapBroadcastTeam(r) {
  let rawMembers = r.members_json !== undefined ? r.members_json : r.members;
  if (typeof rawMembers === 'string') {
    try {
      rawMembers = JSON.parse(rawMembers);
    } catch {
      rawMembers = [];
    }
  }
  const leaderRaw = r.leader_id !== undefined ? r.leader_id : r.leaderId;
  const { members, leaderId } = normalizeBroadcastTeamMembersAndLeader(rawMembers, leaderRaw);
  return {
    id: Number(r.id),
    name: String(r.name || ''),
    department: String(r.department || '').trim() || 'النشاط الطلابي',
    scheduleDay: String(r.schedule_day !== undefined ? r.schedule_day : (r.scheduleDay || '')).trim() || 'الأحد',
    color: sanitizeGroupColor(r.color),
    leaderId,
    members,
    notes: String(r.notes || ''),
    createdById: Number(r.created_by_id !== undefined ? r.created_by_id : (r.createdById || 0)),
    createdByName: String(r.created_by_name !== undefined ? r.created_by_name : (r.createdByName || '')),
    createdAt: r.created_at ? new Date(r.created_at).toISOString() : (r.createdAt || new Date().toISOString()),
  };
}

async function listBroadcastTeamsSafe() {
  await ensureReady();
  if (!isNeon) {
    const db = readLocal();
    return (db.broadcastTeams || []).map(mapBroadcastTeam);
  }
  const r = await getPool().query('SELECT * FROM broadcast_teams ORDER BY id ASC');
  return r.rows.map(mapBroadcastTeam);
}

app.get('/api/broadcast-teams', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const viewer = req.user;
    const sysSettings = await getSystemSettingsSafe();
    const hidePoints = isExemptUnit(viewer) || isBroadcastRestrictedMember(viewer, sysSettings);
    const teams = await listBroadcastTeamsSafe();
    let allUsers = [];
    if (!isNeon) {
      allUsers = readLocal().users || [];
    } else {
      const uR = await getPool().query('SELECT * FROM users ORDER BY id ASC');
      allUsers = uR.rows.map(mapUser);
    }
    const studentsRoster = allUsers.map((u) => {
      const restricted = hidePoints || isExemptUnit(u) || isBroadcastRestrictedMember(u, sysSettings);
      return {
        id: u.id,
        fullName: u.fullName,
        memberCode: u.memberCode,
        role: u.role,
        unit: u.unit,
        gradeOrDept: u.gradeOrDept || '',
        points: restricted ? 0 : Number(u.points || 0),
        isActive: Boolean(u.isActive),
      };
    });
    res.json({ teams, studentsRoster });
  } catch (err) {
    console.error('List broadcast teams error:', err);
    res.status(500).json({ error: 'تعذر جلب فرق الإذاعة المدرسية' });
  }
});

app.post('/api/broadcast-teams', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!hasPerm(actor, 'manage_broadcast_teams')) {
      return res.status(403).json({ error: 'إدارة فرق الإذاعة مخصصة لمن يمتلك صلاحية إدارة فرق الإذاعة المدرسية فقط' });
    }
    const body = req.body || {};
    const name = String(body.name || '').trim().slice(0, 80);
    if (!name) return res.status(400).json({ error: 'يرجى كتابة اسم فريق الإذاعة' });

    const department = String(body.department || 'النشاط الطلابي').trim().slice(0, 80) || 'النشاط الطلابي';
    const scheduleDay = String(body.scheduleDay || 'الأحد').trim().slice(0, 40) || 'الأحد';
    const color = sanitizeGroupColor(body.color);
    const notes = String(body.notes || '').trim().slice(0, 400);

    let allUsers = [];
    if (!isNeon) {
      allUsers = readLocal().users || [];
    } else {
      const uR = await getPool().query('SELECT id FROM users');
      allUsers = uR.rows;
    }
    const validIds = new Set(allUsers.map((u) => Number(u.id)));
    const parsedMembers = parseCleanBroadcastTeamMembers(body.members, validIds);
    const rawLeader =
      body.leaderId !== null && body.leaderId !== undefined && Number(body.leaderId) > 0 && validIds.has(Number(body.leaderId))
        ? Number(body.leaderId)
        : null;
    const { members, leaderId } = normalizeBroadcastTeamMembersAndLeader(parsedMembers, rawLeader);
    const assignedIds = new Set(members.map((m) => m.userId));

    let createdTeam;
    let teams;
    if (!isNeon) {
      const db = readLocal();
      db.broadcastTeams = Array.isArray(db.broadcastTeams) ? db.broadcastTeams : [];
      if (assignedIds.size > 0) {
        db.broadcastTeams = db.broadcastTeams.map((t) => ({
          ...t,
          members: (t.members || []).filter((m) => !assignedIds.has(Number(m.userId))),
          leaderId: t.leaderId !== null && assignedIds.has(Number(t.leaderId)) ? null : t.leaderId,
        }));
      }
      db.counters.broadcastTeams = (db.counters.broadcastTeams || 0) + 1;
      createdTeam = {
        id: db.counters.broadcastTeams,
        name,
        department,
        scheduleDay,
        color,
        leaderId,
        members,
        notes,
        createdById: actor.id,
        createdByName: actor.fullName,
        createdAt: new Date().toISOString(),
      };
      db.broadcastTeams.push(createdTeam);
      writeLocal(db);
      teams = db.broadcastTeams.map(mapBroadcastTeam);
    } else {
      const p = getPool();
      if (assignedIds.size > 0) {
        const existing = await p.query('SELECT * FROM broadcast_teams');
        for (const row of existing.rows) {
          const mapped = mapBroadcastTeam(row);
          const filtered = mapped.members.filter((m) => !assignedIds.has(m.userId));
          const nextLeader = mapped.leaderId !== null && assignedIds.has(mapped.leaderId) ? null : mapped.leaderId;
          if (filtered.length !== mapped.members.length || nextLeader !== mapped.leaderId) {
            await p.query('UPDATE broadcast_teams SET members_json=$1::jsonb, leader_id=$2 WHERE id=$3', [
              JSON.stringify(filtered),
              nextLeader,
              mapped.id,
            ]);
          }
        }
      }
      const inserted = await p.query(
        `INSERT INTO broadcast_teams (name, department, schedule_day, color, leader_id, members_json, notes, created_by_id, created_by_name)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9) RETURNING *`,
        [name, department, scheduleDay, color, leaderId, JSON.stringify(members), notes, actor.id, actor.fullName]
      );
      createdTeam = mapBroadcastTeam(inserted.rows[0]);
      teams = await listBroadcastTeamsSafe();
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast_team.create',
      actionLabel: 'إنشاء فريق إذاعة مدرسية',
      targetType: 'broadcast_team',
      targetId: createdTeam.id,
      targetName: createdTeam.name,
      details: `اليوم: ${createdTeam.scheduleDay} · القسم: ${createdTeam.department} · الأعضاء: ${createdTeam.members.length}`,
    });
    res.status(201).json({ team: createdTeam, teams });
  } catch (err) {
    console.error('Create broadcast team error:', err);
    res.status(500).json({ error: 'تعذر إنشاء فريق الإذاعة المدرسية' });
  }
});

app.post('/api/broadcast-teams/auto-build', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!hasPerm(actor, 'manage_broadcast_teams')) {
      return res.status(403).json({ error: 'توزيع فرق الإذاعة مخصص لأصحاب صلاحية إدارة فرق الإذاعة المدرسية فقط' });
    }
    const body = req.body || {};
    const draftsInput = Array.isArray(body.teams) ? body.teams : [];
    if (draftsInput.length === 0) {
      return res.status(400).json({ error: 'لا توجد فرق لتوزيعها' });
    }
    const replaceExisting = Boolean(body.replaceExisting);

    let allUsers = [];
    if (!isNeon) {
      allUsers = readLocal().users || [];
    } else {
      const uR = await getPool().query('SELECT id FROM users');
      allUsers = uR.rows;
    }
    const validIds = new Set(allUsers.map((u) => Number(u.id)));
    const assignedAll = new Set();
    const drafts = draftsInput.map((item, idx) => {
      const name = String(item?.name || '').trim().slice(0, 80) || `فريق الإذاعة ${idx + 1}`;
      const department = String(item?.department || 'النشاط الطلابي').trim().slice(0, 80) || 'النشاط الطلابي';
      const scheduleDay = String(item?.scheduleDay || 'الأحد').trim().slice(0, 40) || 'الأحد';
      const color = sanitizeGroupColor(item?.color);
      const parsedMembers = parseCleanBroadcastTeamMembers(item?.members, validIds);
      const rawLeader =
        item?.leaderId !== null && item?.leaderId !== undefined && Number(item.leaderId) > 0 && validIds.has(Number(item.leaderId))
          ? Number(item.leaderId)
          : null;
      const norm = normalizeBroadcastTeamMembersAndLeader(parsedMembers, rawLeader);
      for (const m of norm.members) assignedAll.add(m.userId);
      return {
        name,
        department,
        scheduleDay,
        color,
        leaderId: norm.leaderId,
        members: norm.members,
        notes: String(item?.notes || '').trim().slice(0, 400),
      };
    });

    let teams;
    if (!isNeon) {
      const db = readLocal();
      db.broadcastTeams = Array.isArray(db.broadcastTeams) ? db.broadcastTeams : [];
      if (replaceExisting) {
        db.broadcastTeams = [];
      } else if (assignedAll.size > 0) {
        db.broadcastTeams = db.broadcastTeams.map((t) => ({
          ...t,
          members: (t.members || []).filter((m) => !assignedAll.has(Number(m.userId))),
          leaderId: t.leaderId !== null && assignedAll.has(Number(t.leaderId)) ? null : t.leaderId,
        }));
      }
      for (const item of drafts) {
        db.counters.broadcastTeams = (db.counters.broadcastTeams || 0) + 1;
        db.broadcastTeams.push({
          id: db.counters.broadcastTeams,
          ...item,
          createdById: actor.id,
          createdByName: actor.fullName,
          createdAt: new Date().toISOString(),
        });
      }
      writeLocal(db);
      teams = db.broadcastTeams.map(mapBroadcastTeam);
    } else {
      const p = getPool();
      if (replaceExisting) {
        await p.query('DELETE FROM broadcast_teams');
      } else if (assignedAll.size > 0) {
        const existing = await p.query('SELECT * FROM broadcast_teams');
        for (const row of existing.rows) {
          const mapped = mapBroadcastTeam(row);
          const filtered = mapped.members.filter((m) => !assignedAll.has(m.userId));
          const nextLeader = mapped.leaderId !== null && assignedAll.has(mapped.leaderId) ? null : mapped.leaderId;
          if (filtered.length !== mapped.members.length || nextLeader !== mapped.leaderId) {
            await p.query('UPDATE broadcast_teams SET members_json=$1::jsonb, leader_id=$2 WHERE id=$3', [
              JSON.stringify(filtered),
              nextLeader,
              mapped.id,
            ]);
          }
        }
      }
      for (const item of drafts) {
        await p.query(
          `INSERT INTO broadcast_teams (name, department, schedule_day, color, leader_id, members_json, notes, created_by_id, created_by_name)
           VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9)`,
          [item.name, item.department, item.scheduleDay, item.color, item.leaderId, JSON.stringify(item.members), item.notes, actor.id, actor.fullName]
        );
      }
      teams = await listBroadcastTeamsSafe();
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast_team.auto_build',
      actionLabel: 'توزيع تلقائي لفرق الإذاعة المدرسية',
      targetType: 'broadcast_team',
      targetId: null,
      targetName: `${drafts.length} فرق إذاعية`,
      details: replaceExisting ? 'استبدال الفرق السابقة بتوزيع جديد' : 'إضافة فرق جديدة',
    });
    res.status(201).json({ teams });
  } catch (err) {
    console.error('Auto build broadcast teams error:', err);
    res.status(500).json({ error: 'تعذر تنفيذ التوزيع التلقائي لفرق الإذاعة' });
  }
});

app.patch('/api/broadcast-teams/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!hasPerm(actor, 'manage_broadcast_teams')) {
      return res.status(403).json({ error: 'تعديل فرق الإذاعة مخصص لأصحاب صلاحية إدارة فرق الإذاعة المدرسية فقط' });
    }
    const id = Number(req.params.id);
    const body = req.body || {};

    let allUsers = [];
    if (!isNeon) {
      allUsers = readLocal().users || [];
    } else {
      const uR = await getPool().query('SELECT id FROM users');
      allUsers = uR.rows;
    }
    const validIds = new Set(allUsers.map((u) => Number(u.id)));
    const parsedMembers = body.members !== undefined ? parseCleanBroadcastTeamMembers(body.members, validIds) : undefined;
    const rawLeader =
      body.leaderId !== undefined
        ? body.leaderId !== null && Number(body.leaderId) > 0 && validIds.has(Number(body.leaderId))
          ? Number(body.leaderId)
          : null
        : undefined;

    let updatedTeam;
    let teams;
    if (!isNeon) {
      const db = readLocal();
      db.broadcastTeams = Array.isArray(db.broadcastTeams) ? db.broadcastTeams : [];
      const target = db.broadcastTeams.find((t) => Number(t.id) === id);
      if (!target) return res.status(404).json({ error: 'فريق الإذاعة غير موجود' });

      const nextNorm = normalizeBroadcastTeamMembersAndLeader(
        parsedMembers !== undefined ? parsedMembers : target.members,
        rawLeader !== undefined ? rawLeader : target.leaderId
      );
      const assignedIds = new Set(nextNorm.members.map((m) => m.userId));
      if (parsedMembers !== undefined || rawLeader !== undefined) {
        db.broadcastTeams = db.broadcastTeams.map((t) =>
          Number(t.id) === id
            ? t
            : {
                ...t,
                members: (t.members || []).filter((m) => !assignedIds.has(Number(m.userId))),
                leaderId: t.leaderId !== null && assignedIds.has(Number(t.leaderId)) ? null : t.leaderId,
              }
        );
      }
      if (body.name !== undefined && String(body.name).trim()) target.name = String(body.name).trim().slice(0, 80);
      if (body.department !== undefined) target.department = String(body.department).trim().slice(0, 80) || 'النشاط الطلابي';
      if (body.scheduleDay !== undefined) target.scheduleDay = String(body.scheduleDay).trim().slice(0, 40) || 'الأحد';
      if (body.color !== undefined) target.color = sanitizeGroupColor(body.color);
      target.leaderId = nextNorm.leaderId;
      target.members = nextNorm.members;
      if (body.notes !== undefined) target.notes = String(body.notes).trim().slice(0, 400);
      writeLocal(db);
      updatedTeam = mapBroadcastTeam(target);
      teams = db.broadcastTeams.map(mapBroadcastTeam);
    } else {
      const p = getPool();
      const exRes = await p.query('SELECT * FROM broadcast_teams WHERE id=$1 LIMIT 1', [id]);
      if (!exRes.rows[0]) return res.status(404).json({ error: 'فريق الإذاعة غير موجود' });
      const current = mapBroadcastTeam(exRes.rows[0]);
      const nextNorm = normalizeBroadcastTeamMembersAndLeader(
        parsedMembers !== undefined ? parsedMembers : current.members,
        rawLeader !== undefined ? rawLeader : current.leaderId
      );
      const assignedIds = new Set(nextNorm.members.map((m) => m.userId));
      if (parsedMembers !== undefined || rawLeader !== undefined) {
        const others = await p.query('SELECT * FROM broadcast_teams WHERE id <> $1', [id]);
        for (const row of others.rows) {
          const mapped = mapBroadcastTeam(row);
          const filtered = mapped.members.filter((m) => !assignedIds.has(m.userId));
          const nextLeader = mapped.leaderId !== null && assignedIds.has(mapped.leaderId) ? null : mapped.leaderId;
          if (filtered.length !== mapped.members.length || nextLeader !== mapped.leaderId) {
            await p.query('UPDATE broadcast_teams SET members_json=$1::jsonb, leader_id=$2 WHERE id=$3', [
              JSON.stringify(filtered),
              nextLeader,
              mapped.id,
            ]);
          }
        }
      }
      const upd = await p.query(
        `UPDATE broadcast_teams
         SET name=$1, department=$2, schedule_day=$3, color=$4, leader_id=$5, members_json=$6::jsonb, notes=$7
         WHERE id=$8 RETURNING *`,
        [
          body.name !== undefined && String(body.name).trim() ? String(body.name).trim().slice(0, 80) : current.name,
          body.department !== undefined ? (String(body.department).trim().slice(0, 80) || 'النشاط الطلابي') : current.department,
          body.scheduleDay !== undefined ? (String(body.scheduleDay).trim().slice(0, 40) || 'الأحد') : current.scheduleDay,
          body.color !== undefined ? sanitizeGroupColor(body.color) : current.color,
          nextNorm.leaderId,
          JSON.stringify(nextNorm.members),
          body.notes !== undefined ? String(body.notes).trim().slice(0, 400) : current.notes,
          id,
        ]
      );
      updatedTeam = mapBroadcastTeam(upd.rows[0]);
      teams = await listBroadcastTeamsSafe();
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast_team.update',
      actionLabel: 'تحديث فريق إذاعة مدرسية',
      targetType: 'broadcast_team',
      targetId: updatedTeam.id,
      targetName: updatedTeam.name,
      details: `اليوم: ${updatedTeam.scheduleDay} · الأعضاء: ${updatedTeam.members.length}`,
    });
    res.json({ team: updatedTeam, teams });
  } catch (err) {
    console.error('Update broadcast team error:', err);
    res.status(500).json({ error: 'تعذر تحديث فريق الإذاعة' });
  }
});

app.delete('/api/broadcast-teams/:id', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!hasPerm(actor, 'manage_broadcast_teams')) {
      return res.status(403).json({ error: 'حذف فرق الإذاعة مخصص لأصحاب صلاحية إدارة فرق الإذاعة المدرسية فقط' });
    }
    const id = Number(req.params.id);
    let target = null;
    let remaining;
    if (!isNeon) {
      const db = readLocal();
      db.broadcastTeams = Array.isArray(db.broadcastTeams) ? db.broadcastTeams : [];
      target = db.broadcastTeams.find((t) => Number(t.id) === id) || null;
      if (!target) return res.status(404).json({ error: 'فريق الإذاعة غير موجود' });
      db.broadcastTeams = db.broadcastTeams.filter((t) => Number(t.id) !== id);
      writeLocal(db);
      remaining = db.broadcastTeams.map(mapBroadcastTeam);
    } else {
      const p = getPool();
      const ex = await p.query('SELECT * FROM broadcast_teams WHERE id=$1 LIMIT 1', [id]);
      if (!ex.rows[0]) return res.status(404).json({ error: 'فريق الإذاعة غير موجود' });
      target = mapBroadcastTeam(ex.rows[0]);
      await p.query('DELETE FROM broadcast_teams WHERE id=$1', [id]);
      remaining = await listBroadcastTeamsSafe();
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast_team.delete',
      actionLabel: 'حذف فريق إذاعة مدرسية',
      targetType: 'broadcast_team',
      targetId: id,
      targetName: target?.name || `#${id}`,
      details: `تم حذف فريق الإذاعة (${target?.scheduleDay || ''})`,
    });
    res.json({ teams: remaining });
  } catch (err) {
    console.error('Delete broadcast team error:', err);
    res.status(500).json({ error: 'تعذر حذف فريق الإذاعة' });
  }
});

app.post('/api/broadcast-teams/:id/assign-broadcast', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!hasPerm(actor, 'manage_broadcast_teams')) {
      return res.status(403).json({ error: 'إسناد الإذاعات للفرق مخصص لأصحاب صلاحية إدارة فرق الإذاعة المدرسية فقط' });
    }
    const teamId = Number(req.params.id);
    const broadcastId = Number(req.body?.broadcastId);
    if (!Number.isInteger(teamId) || teamId <= 0 || !Number.isInteger(broadcastId) || broadcastId <= 0) {
      return res.status(400).json({ error: 'يرجى تحديد الفريق والإذاعة المطلوبة' });
    }
    const sysSettings = await getSystemSettingsSafe();
    const teams = await listBroadcastTeamsSafe();
    const team = teams.find((t) => Number(t.id) === teamId) || null;
    if (!team) {
      return res.status(404).json({ error: 'فريق الإذاعة غير موجود' });
    }

    let allUsers = [];
    let allBroadcasts = [];
    let existingParts = [];
    if (!isNeon) {
      const db = readLocal();
      allUsers = db.users || [];
      allBroadcasts = db.broadcasts || [];
      existingParts = db.broadcastParticipations || [];
    } else {
      const p = getPool();
      const [uRes, bRes, pRes] = await Promise.all([
        p.query('SELECT * FROM users ORDER BY id ASC'),
        p.query('SELECT * FROM broadcasts ORDER BY id DESC'),
        p.query('SELECT * FROM broadcast_participations ORDER BY id DESC'),
      ]);
      allUsers = uRes.rows.map(mapUser);
      allBroadcasts = bRes.rows.map(mapBroadcast);
      existingParts = pRes.rows.map(mapBroadcastParticipation);
    }

    const broadcast = allBroadcasts.find((b) => Number(b.id) === broadcastId) || null;
    if (!broadcast) {
      return res.status(404).json({ error: 'الإذاعة المحددة غير موجودة' });
    }
    if (broadcast.status === 'aired') {
      return res.status(400).json({ error: 'هذه الإذاعة تم تنفيذها بالفعل ولا يمكن إسنادها كإذاعة غير منفذة' });
    }

    const userById = new Map(allUsers.map((u) => [Number(u.id), u]));
    const presentersText = (team.members || [])
      .map((m) => {
        const mu = userById.get(Number(m.userId));
        if (!mu) return null;
        return `${BROADCAST_ROLE_DISPLAY_LABELS[m.roleKey] || 'مشارك'}: ${mu.fullName}`;
      })
      .filter(Boolean)
      .join(' · ');

    const eligibleMembers = (team.members || []).filter((m) => {
      const mu = userById.get(Number(m.userId));
      return Boolean(mu && mu.isActive && mu.unit !== 'exempt' && !isMgmt(mu.role, sysSettings));
    });

    const lockedParts = existingParts.filter(
      (part) => Number(part.broadcastId) === broadcast.id && part.attendanceStatus !== 'registered'
    );
    const usedSegments = new Set(lockedParts.map((part) => part.segmentKey));
    const assignedStudentIds = new Set(lockedParts.map((part) => Number(part.studentId)));
    const validSegSet = new Set(BROADCAST_SEGMENT_OPTIONS.map((s) => s.key));
    const plannedAssignments = [];

    for (const m of eligibleMembers) {
      if (assignedStudentIds.has(Number(m.userId))) continue;
      if (validSegSet.has(m.roleKey) && !usedSegments.has(m.roleKey)) {
        const mu = userById.get(Number(m.userId));
        const segMeta = BROADCAST_SEGMENT_OPTIONS.find((s) => s.key === m.roleKey);
        if (mu && segMeta) {
          usedSegments.add(segMeta.key);
          assignedStudentIds.add(Number(mu.id));
          plannedAssignments.push({ user: mu, segmentKey: segMeta.key, segmentLabel: segMeta.label });
        }
      }
    }
    for (const m of eligibleMembers) {
      if (assignedStudentIds.has(Number(m.userId)) || m.roleKey === 'backup') continue;
      const openSeg = BROADCAST_SEGMENT_OPTIONS.find((s) => !usedSegments.has(s.key));
      if (!openSeg) break;
      const mu = userById.get(Number(m.userId));
      if (mu) {
        usedSegments.add(openSeg.key);
        assignedStudentIds.add(Number(mu.id));
        plannedAssignments.push({ user: mu, segmentKey: openSeg.key, segmentLabel: openSeg.label });
      }
    }

    const todayDate = getRiyadhTodayDate();
    let updatedBroadcast = broadcast;
    if (!isNeon) {
      const db = readLocal();
      const bIdx = (db.broadcasts || []).findIndex((b) => Number(b.id) === broadcast.id);
      if (bIdx === -1) return res.status(404).json({ error: 'الإذاعة المحددة غير موجودة' });
      db.broadcasts[bIdx] = {
        ...db.broadcasts[bIdx],
        teamId: team.id,
        teamName: team.name,
        presenters: presentersText || db.broadcasts[bIdx].presenters,
      };
      updatedBroadcast = db.broadcasts[bIdx];
      db.broadcastParticipations = (db.broadcastParticipations || []).filter(
        (part) => !(Number(part.broadcastId) === broadcast.id && part.attendanceStatus === 'registered')
      );
      for (const item of plannedAssignments) {
        db.counters.broadcastParticipations = (db.counters.broadcastParticipations || 0) + 1;
        db.broadcastParticipations.unshift({
          id: db.counters.broadcastParticipations,
          broadcastId: broadcast.id,
          broadcastTitle: broadcast.title,
          broadcastAirDate: broadcast.airDate,
          studentId: item.user.id,
          studentName: item.user.fullName,
          studentCode: item.user.memberCode,
          studentUnit: item.user.unit,
          segmentKey: item.segmentKey,
          segmentLabel: item.segmentLabel,
          attendanceStatus: 'registered',
          deductedPoints: 0,
          disciplineLogId: null,
          markedByName: null,
          markedAt: null,
          appliedDate: todayDate,
          transferredFromId: null,
          transferredFromName: null,
          transferredToTeamName: null,
          transferredAt: null,
          createdAt: new Date().toISOString(),
        });
      }
      writeLocal(db);
    } else {
      const p = getPool();
      const updRes = await p.query(
        'UPDATE broadcasts SET team_id=$1, team_name=$2, presenters=$3 WHERE id=$4 RETURNING *',
        [team.id, team.name, presentersText || broadcast.presenters, broadcast.id]
      );
      if (updRes.rows[0]) updatedBroadcast = mapBroadcast(updRes.rows[0]);
      await p.query(
        "DELETE FROM broadcast_participations WHERE broadcast_id=$1 AND attendance_status='registered'",
        [broadcast.id]
      );
      for (const item of plannedAssignments) {
        await p.query(
          `INSERT INTO broadcast_participations
           (broadcast_id, broadcast_title, broadcast_air_date, student_id, student_name, student_code, student_unit, segment_key, segment_label, attendance_status, deducted_points, discipline_log_id, marked_by_name, marked_at, applied_date)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
          [
            broadcast.id,
            broadcast.title,
            broadcast.airDate,
            item.user.id,
            item.user.fullName,
            item.user.memberCode,
            item.user.unit,
            item.segmentKey,
            item.segmentLabel,
            'registered',
            0,
            null,
            null,
            null,
            todayDate,
          ]
        );
      }
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast.assign_team',
      actionLabel: 'إسناد إذاعة غير منفذة لفريق إذاعي',
      targetType: 'broadcast',
      targetId: updatedBroadcast.id,
      targetName: updatedBroadcast.title,
      details: `الفريق: ${team.name} · تم توزيع ${plannedAssignments.length} فقرات على الطلاب`,
    });
    res.json({
      broadcast: updatedBroadcast,
      assignedCount: plannedAssignments.length,
      message: `تم إسناد إذاعة «${updatedBroadcast.title}» إلى ${team.name} وتوزيع ${plannedAssignments.length} فقرات على الأعضاء`,
    });
  } catch (err) {
    console.error('Assign broadcast to team error:', err);
    res.status(500).json({ error: 'تعذر إسناد الإذاعة للفريق' });
  }
});

app.post('/api/broadcasts/:id/unassign-team', requireAuth, async (req, res) => {
  try {
    await ensureReady();
    const actor = req.user;
    if (!hasPerm(actor, 'manage_broadcast_teams') && !hasPerm(actor, 'manage_broadcasts')) {
      return res.status(403).json({ error: 'إلغاء إسناد الإذاعات مخصص لأصحاب صلاحية الإذاعة أو فرق الإذاعة فقط' });
    }
    const broadcastId = Number(req.params.id);
    if (!Number.isInteger(broadcastId) || broadcastId <= 0) {
      return res.status(400).json({ error: 'معرف الإذاعة غير صالح' });
    }

    let updatedBroadcast = null;
    let removedCount = 0;

    if (!isNeon) {
      const db = readLocal();
      const bIdx = (db.broadcasts || []).findIndex((b) => Number(b.id) === broadcastId);
      if (bIdx === -1) return res.status(404).json({ error: 'الإذاعة المحددة غير موجودة' });
      const targetBroadcast = db.broadcasts[bIdx];
      if (targetBroadcast.status === 'aired') {
        return res.status(400).json({ error: 'تم تنفيذ هذه الإذاعة بالفعل ولا يمكن إلغاء تكليفها' });
      }
      const prevLen = (db.broadcastParticipations || []).length;
      db.broadcastParticipations = (db.broadcastParticipations || []).filter(
        (p) => !(Number(p.broadcastId) === broadcastId && p.attendanceStatus === 'registered')
      );
      removedCount = prevLen - db.broadcastParticipations.length;
      db.broadcasts[bIdx] = {
        ...targetBroadcast,
        teamId: null,
        teamName: '',
        presenters: '',
      };
      updatedBroadcast = db.broadcasts[bIdx];
      writeLocal(db);
    } else {
      const p = getPool();
      const existingRes = await p.query('SELECT * FROM broadcasts WHERE id=$1 LIMIT 1', [broadcastId]);
      if (existingRes.rowCount === 0) {
        return res.status(404).json({ error: 'الإذاعة المحددة غير موجودة' });
      }
      const existing = mapBroadcast(existingRes.rows[0]);
      if (existing.status === 'aired') {
        return res.status(400).json({ error: 'تم تنفيذ هذه الإذاعة بالفعل ولا يمكن إلغاء تكليفها' });
      }
      const delRes = await p.query(
        "DELETE FROM broadcast_participations WHERE broadcast_id=$1 AND attendance_status='registered'",
        [broadcastId]
      );
      removedCount = delRes.rowCount ?? 0;
      const updRes = await p.query(
        "UPDATE broadcasts SET team_id=NULL, team_name='', presenters='' WHERE id=$1 RETURNING *",
        [broadcastId]
      );
      updatedBroadcast = updRes.rows[0] ? mapBroadcast(updRes.rows[0]) : {
        ...existing,
        teamId: null,
        teamName: '',
        presenters: '',
      };
    }

    await recordAuditLog(actor, {
      category: 'broadcasts',
      action: 'broadcast.unassign_team',
      actionLabel: 'إلغاء إسناد إذاعة عن الفرقة والطلاب',
      targetType: 'broadcast',
      targetId: updatedBroadcast.id,
      targetName: updatedBroadcast.title,
      details: `تم إلغاء التكليف عن ${removedCount} طالب وإزالة الربط بالفرقة`,
    });
    res.json({
      broadcast: updatedBroadcast,
      removedCount,
      message: `تم إلغاء تكليف إذاعة «${updatedBroadcast.title}» عن الطلاب والفرقة بنجاح`,
    });
  } catch (err) {
    console.error('Unassign broadcast from team error:', err);
    res.status(500).json({ error: 'تعذر إلغاء إسناد الإذاعة' });
  }
});

app.get(['/app.js', '/assets/app.js'], (_req, res) => {
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.sendFile(path.join(__dirname, 'app.js'));
});

app.get(['/app.css', '/assets/app.css'], (_req, res) => {
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.sendFile(path.join(__dirname, 'app.css'));
});

app.get(['/moe-logo.png', '/assets/moe-logo.png'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'moe-logo.png'));
});

app.get(['/system-logo.jpeg', '/assets/system-logo.jpeg', '/favicon.ico'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'system-logo.jpeg'));
});

app.get(['/portal_hero_scene_1794824065167.jpg', '/src/assets/images/portal_hero_scene_1794824065167.jpg'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'portal_hero_scene_1794824065167.jpg'));
});

app.use('/assets', express.static(path.join(__dirname, 'assets'), {
  maxAge: '7d',
}));

const SERVICE_WORKER_JS = `self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  let payload = {
    title: 'رسالة جديدة في الدردشة العامة',
    body: 'وصلت رسالة جديدة في دردشة النشاط الطلابي.',
    icon: '/assets/system-logo.jpeg',
    badge: '/assets/system-logo.jpeg',
    tag: 'public-chat-message',
    url: '/?section=chat',
  };

  if (event.data) {
    try {
      const parsed = event.data.json();
      payload = {
        ...payload,
        ...parsed,
        url: parsed?.data?.url || parsed?.url || payload.url,
      };
    } catch {
      const text = event.data.text();
      if (text) payload.body = text;
    }
  }

  const options = {
    body: payload.body,
    icon: payload.icon || '/assets/system-logo.jpeg',
    badge: payload.badge || '/assets/system-logo.jpeg',
    tag: payload.tag || 'public-chat-message',
    renotify: true,
    dir: 'rtl',
    lang: 'ar',
    vibrate: [180, 90, 180],
    data: {
      url: payload.url || '/?section=chat',
      messageId: payload.messageId || null,
    },
  };

  event.waitUntil(self.registration.showNotification(payload.title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const rawUrl = (event.notification.data && event.notification.data.url) || '/?section=chat';
  const targetUrl = new URL(rawUrl, self.location.origin).href;

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if (client.url.startsWith(self.location.origin)) {
          try {
            client.postMessage({ type: 'NAVIGATE_CHAT', url: targetUrl });
          } catch {
            // ignore
          }
          if ('focus' in client) {
            return client.focus();
          }
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});
`;

const WEB_MANIFEST_JSON = JSON.stringify({
  id: '/',
  name: 'منظومة النشاط الطلابي',
  short_name: 'النشاط',
  description: 'نظام إدارة النشاط الطلابي والدردشة المباشرة والإذاعة المدرسية',
  start_url: '/',
  scope: '/',
  display: 'standalone',
  dir: 'rtl',
  lang: 'ar',
  theme_color: '#0e5645',
  background_color: '#f8fafc',
  icons: [
    { src: '/assets/system-logo.jpeg', sizes: '192x192', type: 'image/jpeg', purpose: 'any' },
    { src: '/assets/system-logo.jpeg', sizes: '512x512', type: 'image/jpeg', purpose: 'any' },
  ],
}, null, 2);

app.get('/sw.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.send(SERVICE_WORKER_JS);
});

app.get('/manifest.webmanifest', (_req, res) => {
  res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.send(WEB_MANIFEST_JSON);
});

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.sendFile(path.join(__dirname, 'index.html'));
});

const httpServer = http.createServer(app);
const chatWss = new WebSocketServer({ noServer: true });

httpServer.on('upgrade', async (request, socket, head) => {
  try {
    const parsedUrl = new URL(request.url || '/', `http://${request.headers.host || 'localhost'}`);
    if (parsedUrl.pathname !== '/ws/chat') {
      socket.destroy();
      return;
    }
    const token = (parsedUrl.searchParams.get('token') || '').trim();
    if (!token) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }
    const payload = jwt.verify(token, JWT_SECRET);
    const branch = normalizeSystemBranch(payload.branch);
    const rawUser = await findUserById(payload.userId, branch);
    if (!rawUser || !rawUser.isActive) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }
    const sysSettings = await getSystemSettingsSafe(branch);
    const user = sanitizeUser(rawUser, null, sysSettings, branch);

    chatWss.handleUpgrade(request, socket, head, async (ws) => {
      const client = { ws, user, branch, isAlive: true };
      chatClients.add(client);

      ws.on('pong', () => { client.isAlive = true; });
      ws.on('close', () => { chatClients.delete(client); broadcastChatPresence(branch); });
      ws.on('error', () => { chatClients.delete(client); broadcastChatPresence(branch); });

      try {
        const isMod = canModerateChat(user);
        const [messages, settings] = await Promise.all([
          listChatMessages(150, branch, isMod),
          getChatSettings(branch),
        ]);
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({
            type: 'chat:init',
            messages,
            settings,
            onlineUsers: getOnlineChatUsers(branch),
            retentionHours: CHAT_RETENTION_HOURS,
          }));
        }
        broadcastChatPresence(branch);
      } catch { /* ignore */ }
    });
  } catch {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    socket.destroy();
  }
});

const wsHeartbeat = setInterval(() => {
  const changedBranches = new Set();
  for (const c of chatClients) {
    if (!c.isAlive) {
      chatClients.delete(c);
      c.ws.terminate();
      changedBranches.add(c.branch);
      continue;
    }
    c.isAlive = false;
    try { c.ws.ping(); } catch { chatClients.delete(c); changedBranches.add(c.branch); }
  }
  for (const b of changedBranches) {
    broadcastChatPresence(b);
  }
}, 30_000);
wsHeartbeat.unref?.();

const chatPurgeTimer = setInterval(async () => {
  if (chatClients.size === 0) return;
  try {
    const activeBranches = new Set();
    for (const c of chatClients) {
      if (c && c.branch) activeBranches.add(c.branch);
    }
    for (const branch of activeBranches) {
      const removed = await purgeExpiredChatMessages(branch);
      if (removed > 0 && chatClients.size > 0) {
        const [plainMessages, modMessages] = await Promise.all([
          listChatMessages(150, branch, false),
          listChatMessages(150, branch, true),
        ]);
        const plainSerialized = JSON.stringify({ type: 'chat:purged', removedCount: removed, messages: plainMessages });
        const modSerialized = JSON.stringify({ type: 'chat:purged', removedCount: removed, messages: modMessages });
        for (const c of chatClients) {
          if (c.branch !== branch) continue;
          if (c.ws.readyState !== WebSocket.OPEN) continue;
          try { c.ws.send(canModerateChat(c.user) ? modSerialized : plainSerialized); } catch { /* ignore */ }
        }
      }
    }
  } catch { /* ignore */ }
}, 15 * 60 * 1000);
chatPurgeTimer.unref?.();

httpServer.listen(PORT, '0.0.0.0', () => {
  console.log(`Student Activity System running on port ${PORT}`);
});
