import { state, $, canAccessAllStorage, syncAuthStorageFlags } from '../core/state.js';
import { app } from '../core/registry.js';

let sharedAudioCtx = null;
let lastNotifSoundAt = 0;

export function ensureAudioContext() {
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtx) return null;
  if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
    sharedAudioCtx = new AudioCtx();
  }
  return sharedAudioCtx;
}

export function unlockAudioContext() {
  try {
    const ctx = ensureAudioContext();
    if (ctx && ctx.state === 'suspended') {
      ctx.resume().catch(() => {});
    }
  } catch (_) {}
}

export function scheduleTone(ctx, freq, startOffset, duration, peakGain = 0.06, type = 'sine') {
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();
  const start = ctx.currentTime + startOffset;
  osc.type = type;
  osc.frequency.setValueAtTime(freq, start);
  gain.gain.setValueAtTime(0.0001, start);
  gain.gain.exponentialRampToValueAtTime(peakGain, start + 0.015);
  gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);
  osc.connect(gain);
  gain.connect(ctx.destination);
  osc.start(start);
  osc.stop(start + duration + 0.02);
}

export function playNotificationSound(kind = 'info', force = false) {
  if (!force && (!state.settings || !state.settings.messageSounds)) return;
  const now = Date.now();
  if (!force && now - lastNotifSoundAt < 250) return;
  lastNotifSoundAt = now;
  try {
    const ctx = ensureAudioContext();
    if (!ctx) return;
    if (ctx.state === 'suspended') {
      ctx.resume().catch(() => {});
    }
    if (kind === 'file_received') {
      // Uplifting 3-note arpeggio: C5 -> E5 -> G5
      scheduleTone(ctx, 523.25, 0.0, 0.22, 0.065, 'sine');
      scheduleTone(ctx, 659.25, 0.075, 0.22, 0.06, 'sine');
      scheduleTone(ctx, 783.99, 0.15, 0.30, 0.055, 'sine');
    } else if (kind === 'send_ok' || kind === 'file_sent') {
      // Crisp gentle confirmation: D5 -> A5
      scheduleTone(ctx, 587.33, 0.0, 0.16, 0.045, 'sine');
      scheduleTone(ctx, 880.0, 0.07, 0.22, 0.04, 'sine');
    } else if (kind === 'approval') {
      // Attentive two-pulse bell chime: F#5 -> B5
      scheduleTone(ctx, 739.99, 0.0, 0.18, 0.06, 'triangle');
      scheduleTone(ctx, 987.77, 0.11, 0.28, 0.055, 'triangle');
    } else {
      // Warm rising chime for private messages / general notices: E5 -> A5
      scheduleTone(ctx, 659.25, 0.0, 0.16, 0.055, 'sine');
      scheduleTone(ctx, 880.0, 0.08, 0.24, 0.05, 'sine');
    }
  } catch (_) {}
}

export function playMessageChime() {
  playNotificationSound('message');
}

export function updateSoundToggleUI() {
  const enabled = Boolean(state.settings && state.settings.messageSounds);
  const btn = $('btnNotifSoundToggle');
  if (btn) {
    btn.textContent = enabled ? '🔊 On' : '🔇 Off';
    btn.setAttribute('aria-pressed', String(enabled));
    btn.title = enabled ? 'Notification sounds ON — click to mute' : 'Notification sounds OFF — click to unmute';
  }
  if ($('setMessageSounds')) {
    $('setMessageSounds').checked = enabled;
  }
}


Object.assign(app, {
  ensureAudioContext,
  unlockAudioContext,
  scheduleTone,
  playNotificationSound,
  playMessageChime,
  updateSoundToggleUI,
});
