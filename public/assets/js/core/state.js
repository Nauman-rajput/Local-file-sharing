// Shared application state and DOM lookup helper.
export const state = {
  info: null,
  activeUrl: '',
  me: null,            // { id, name, role, ip }
  joinPinRequired: false,
  cookiePersistent: false,
  authTab: 'register', // 'register' | 'login'
  scope: 'received',   // 'received' | 'shared' | 'my_received' | 'my_shared' | 'personal' | 'vault' | 'all_storage' | 'user_files'
  activeVaultId: '',   // selected unlocked vault ID when scope === 'vault'
  unlockedVaults: [],  // string[]
  vaultNames: {},      // { [id]: name }
  allStorageGranted: false,
  allStoragePending: false,
  allStorageOwnerFilter: 'all',
  allStorageSectionFilter: 'all',
  inspectUserId: '',
  inspectSection: 'all',
  adminDashboard: null,
  adminRefreshTimer: null,
  adminExchangeDeviceFilter: 'all',
  adminExchangeSearch: '',
  peers: {
    me: null,
    online: [],
    registered: [],
    incomingRequests: [],
    outgoingRequests: [],
    activePeers: [],
    unlockedVaults: [],
  },
  category: 'all',     // 'all' | 'Images' | 'Videos' | 'Audio' | 'Documents' | 'Archives' | 'Apps' | 'Code' | 'Others'
  currentDir: '',      // '' or scoped subfolder
  categoryCounts: {},
  uploadTarget: 'personal',
  pendingShareBatch: [],
  shareModalPaths: [],
  shareModalFileNames: [],
  items: [],
  notes: [],
  search: '',
  sort: 'newest',
  viewMode: localStorage.getItem('ld_view') || 'grid',
  selectMode: false,
  selected: new Set(),
  activeTab: 'home',
  notifications: [],
  notifFilter: 'all',
  notifOpen: false,
  prevThreadUnreads: {},
  recentNotifKeys: new Map(),
  hostPendingDevices: [],
  eventSource: null,
  uploads: [],
  profile: null,
  settings: {
    viewMode: localStorage.getItem('ld_view') || 'grid',
    parallelStreams: parseInt(localStorage.getItem('ld_streams') || '4', 10),
    autoAcceptContacts: false,
    messageSounds: true,
  },
  avatarVersion: Date.now(),
  activeProfileTab: 'profile',
  contacts: {
    contacts: [],
    incoming: [],
    outgoing: [],
  },
  contactSearch: '',
  messages: {
    threads: [],
    totalUnread: 0,
    activePeerId: '',
    activePeer: null,
    activeMessages: [],
    isContact: true,
  },
  chatThreadSearch: '',
  publicProfileTarget: null,
  dmRefreshTimer: null,
  contactRefreshTimer: null,
  profileRefreshTimer: null,
  activeWorkers: 0,
  parallelStreams: parseInt(localStorage.getItem('ld_streams') || '4', 10),
  refreshTimer: null,
  peersRefreshTimer: null,
  progressRafScheduled: false,
  lastProgressPaint: 0,
  approvalPollTimer: null,
  policy: { pinEnabled: true, requireApproval: false, protectDelete: true, readOnlyLan: false },
};

export const $ = (id) => document.getElementById(id);

export function canAccessAllStorage() {
  if (state.info && state.info.isLocal) return true;
  if (state.me && (state.me.id === 'ADMIN' || state.me.role === 'admin')) return true;
  return Boolean(state.allStorageGranted);
}

export function syncAuthStorageFlags(obj) {
  if (!obj) return;
  if (typeof obj.allStorageGranted === 'boolean') state.allStorageGranted = obj.allStorageGranted;
  if (typeof obj.allStoragePending === 'boolean') state.allStoragePending = obj.allStoragePending;
  if (obj.isLocal) {
    state.allStorageGranted = true;
    state.allStoragePending = false;
  }
}


