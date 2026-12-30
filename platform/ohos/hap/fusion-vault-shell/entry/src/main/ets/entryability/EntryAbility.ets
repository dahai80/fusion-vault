import UIAbility from '@ohos.app.ability.UIAbility';
import hilog from '@ohos.hilog';
import window from '@ohos.window';
import { VaultManager } from '../vault/VaultManager';

const TAG = 'fusion-vault-shell';

export default class EntryAbility extends UIAbility {
    private vaultManager: VaultManager | undefined = undefined;

    onCreate(): void {
        hilog.info(0x0000, TAG, 'EntryAbility onCreate');
        // this.context is only assigned by the framework by the time onCreate
        // runs — a field initializer would capture undefined and crash init().
        this.vaultManager = new VaultManager(this.context);
        AppStorage.setOrCreate('vaultManager', this.vaultManager);
    }

    onDestroy(): void {
        hilog.info(0x0000, TAG, 'EntryAbility onDestroy');
    }

    onWindowStageCreate(windowStage: window.WindowStage): void {
        windowStage.loadContent('pages/Index', (err) => {
            if (err.code) {
                hilog.error(0x0000, TAG, 'loadContent failed: %{public}s', JSON.stringify(err));
                return;
            }
            hilog.info(0x0000, TAG, 'loadContent ok');
            this.autoStartVault();
        });
    }

    private autoStartVault(): void {
        const manager = this.vaultManager;
        if (!manager) {
            hilog.error(0x0000, TAG, 'autoStart: no vaultManager');
            return;
        }
        manager.start().then((rc: number) => {
            hilog.info(0x0000, TAG, 'autoStart vault_start rc %{public}d', rc);
        }).catch((e: object) => {
            hilog.error(0x0000, TAG, 'autoStart failed: %{public}s', JSON.stringify(e));
        });
    }
}
