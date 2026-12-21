<script setup lang="ts">
import { ref } from 'vue';
import { Loader2, Server } from 'lucide-vue-next';
import Brand from '../components/Brand.vue';
import { attempt, changeServer, cloud, completeMfaSignIn, signIn, signInWithGoogle, state, toast, succeeded } from '../store';
import { googleAvailable } from '../lib/google';

const create = ref(false);
const email = ref('');
const password = ref('');
const busy = ref(false);
const showServer = ref(false);
const server = ref(state.settings?.apiUrl ?? '');
const usesFirebase = cloud().usesFirebase;
/** Two-step sign-in: the password was right, the authenticator code comes next. */
const mfaStep = ref(false);
const code = ref('');

async function submit() {
  busy.value = true;
  const r = await attempt(() => signIn(email.value.trim(), password.value, create.value));
  if (r === 'mfa') {
    mfaStep.value = true;
    password.value = '';
  }
  busy.value = false;
}

const showGoogle = googleAvailable() && usesFirebase;

async function google() {
  busy.value = true;
  if ((await attempt(() => signInWithGoogle())) === 'mfa') mfaStep.value = true;
  busy.value = false;
}

async function submitCode() {
  busy.value = true;
  await attempt(() => completeMfaSignIn(code.value));
  code.value = '';
  busy.value = false;
}

async function saveServer() {
  busy.value = true;
  if (await succeeded(() => changeServer(server.value))) {
    showServer.value = false;
    toast('Server saved.', 'success');
  }
  busy.value = false;
}

async function reset() {
  if (!email.value.trim()) {
    toast('Enter your email first.', 'info');
    return;
  }
  if (await succeeded(() => cloud().sendPasswordReset(email.value.trim()))) {
    toast('If an account exists, a reset link is on its way to your email.', 'success');
  }
}
</script>

<template>
  <main class="flex-1 overflow-y-auto safe-top">
    <div class="max-w-md mx-auto px-6 py-10">
      <Brand
        :title="create ? 'Create your account' : 'Sign in to Secapper'"
        subtitle="Your files are encrypted on this phone before they are uploaded. Nobody else can read them."
      />

      <form v-if="mfaStep" class="space-y-4" @submit.prevent="submitCode">
        <p class="text-[14px]">Two-step sign-in is on. Enter the 6-digit code from your authenticator app.</p>
        <div>
          <label class="label" for="code">Code</label>
          <input id="code" v-model="code" class="field tracking-widest text-center text-[20px]" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required autofocus />
        </div>
        <button class="btn-primary w-full" :disabled="busy">
          <Loader2 v-if="busy" class="w-5 h-5 animate-spin" /> Verify
        </button>
        <button type="button" class="w-full text-[14px] muted" @click="mfaStep = false">Back</button>
      </form>
      <form v-else class="space-y-4" @submit.prevent="submit">
        <div>
          <label class="label" for="email">Email</label>
          <input id="email" v-model="email" class="field" type="email" autocomplete="email" inputmode="email" required />
        </div>
        <div>
          <label class="label" for="password">Account password</label>
          <input
            id="password"
            v-model="password"
            class="field"
            type="password"
            :autocomplete="create ? 'new-password' : 'current-password'"
            :minlength="create ? 8 : undefined"
            required
          />
          <p v-if="create" class="mt-1.5 text-[12px] muted">At least 8 characters. Your vault gets its own passphrase next.</p>
        </div>
        <button class="btn-primary w-full" type="submit" :disabled="busy">
          <Loader2 v-if="busy" class="w-4 h-4 animate-spin" />
          {{ create ? 'Create account' : 'Sign in' }}
        </button>
        <template v-if="showGoogle">
          <div class="flex items-center gap-3 text-[12px] muted"><span class="h-px flex-1 bg-current opacity-20" />or<span class="h-px flex-1 bg-current opacity-20" /></div>
          <button class="btn-secondary w-full" type="button" :disabled="busy" @click="google">Continue with Google</button>
        </template>
      </form>

      <div v-if="!mfaStep" class="mt-5 flex items-center justify-between">
        <button class="btn-link" @click="create = !create">{{ create ? 'I have an account' : 'New here? Create an account' }}</button>
        <button v-if="!create && usesFirebase" class="btn-link" @click="reset">Forgot password?</button>
      </div>

      <p v-if="!usesFirebase" class="mt-6 rounded-xl bg-[#FFFAEB] dark:bg-[#3B2A07] px-4 py-3 text-[12.5px] text-[#B54708] dark:text-[#FDB022]">
        Development server: any email signs in and the password is not checked.
      </p>

      <div class="mt-8 card p-4">
        <button class="w-full flex items-center gap-3 text-left" @click="showServer = !showServer">
          <Server class="w-5 h-5 muted shrink-0" />
          <span class="flex-1 min-w-0">
            <span class="block text-[13px] font-medium heading">Server</span>
            <span class="block text-[12px] muted truncate">{{ state.settings?.apiUrl }}</span>
          </span>
          <span class="btn-link text-[13px]">{{ showServer ? 'Close' : 'Change' }}</span>
        </button>
        <form v-if="showServer" class="mt-3 space-y-3" @submit.prevent="saveServer">
          <input v-model="server" class="field" type="url" inputmode="url" placeholder="https://api.secapper.app" required />
          <p class="text-[12px] muted">
            For a server on your PC, use its Wi-Fi address, e.g. http://192.168.1.20:8080 (http://10.0.2.2:8080 in the Android emulator).
          </p>
          <button class="btn-secondary w-full" type="submit" :disabled="busy">Save server</button>
        </form>
      </div>
    </div>
  </main>
</template>
