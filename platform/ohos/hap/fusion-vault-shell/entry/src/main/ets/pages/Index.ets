import { VaultManager } from '../vault/VaultManager';

@Entry
@Component
struct Index {
    @State status: string = 'idle';
    private manager: VaultManager | undefined = AppStorage.get<VaultManager>('vaultManager');

    startVault(): void {
        const manager = this.manager;
        if (!manager) {
            this.status = 'manager unavailable';
            return;
        }
        manager.start().then(() => {
            this.status = manager.statusText();
        }).catch((e: object) => {
            this.status = `error: ${JSON.stringify(e)}`;
        });
    }

    refreshStatus(): void {
        if (!this.manager) {
            return;
        }
        this.status = this.manager.statusText();
    }

    build() {
        Column({ space: 16 }) {
            Text('fusion-vault')
                .fontSize(24)
                .fontWeight(FontWeight.Bold)
            Text(`status: ${this.status}`)
                .fontSize(16)
            Button('Start daemon')
                .width('80%')
                .onClick(() => this.startVault())
            Button('Refresh status')
                .width('80%')
                .onClick(() => this.refreshStatus())
        }
        .width('100%')
        .height('100%')
        .justifyContent(FlexAlign.Center)
    }
}
