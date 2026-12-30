import { vaultStart, vaultRunning } from 'libvault_spawn.so';
import common from '@ohos.app.ability.common';
import hilog from '@ohos.hilog';

const TAG = 'VaultManager';
// SELinux denies execv of any app-shipped binary on phones (verified by
// fusion-gateway-shell). The daemon therefore runs INSIDE this process:
// libvault_spawn.so dlopens the Rust cdylib libvault_daemon.so and calls
// vault_start(home), which spawns the agent on its own thread. No child
// process, no exec.

export class VaultManager {
    private context: common.Context;
    private homeDir: string = '';
    private startRc: number = -1;

    constructor(context: common.Context) {
        this.context = context;
    }

    async start(): Promise<number> {
        if (this.running()) {
            hilog.info(0x0000, TAG, 'vault daemon already running');
            return 0;
        }
        this.homeDir = this.context.filesDir;
        // vault_start sets FUSION_VAULT_HOME and serves
        // <home>/.fusion-vault/{agent.sock,ctrl.sock} on a daemon thread.
        const rc = vaultStart(this.homeDir);
        this.startRc = rc;
        hilog.info(0x0000, TAG, 'vault_start(%{public}s) rc %{public}d', this.homeDir, rc);
        AppStorage.setOrCreate('vaultStartRc', rc);
        return rc;
    }

    running(): boolean {
        return vaultRunning();
    }

    getHomeDir(): string {
        return this.homeDir;
    }

    statusText(): string {
        if (this.running()) {
            return `running (home ${this.homeDir})`;
        }
        if (this.startRc === 1) {
            return 'already running';
        }
        if (this.startRc === 2) {
            return 'start failed: null home';
        }
        return this.startRc === 0 ? 'starting' : 'stopped';
    }
}
