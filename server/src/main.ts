/**
 * Entry point: PLENIPO_CONFIG names the configuration file (default /etc/plenipo/config.json).
 * SIGTERM and SIGINT stop accepting requests, let those in flight finish, then close the stores.
 */
import { ConfigError, loadConfig } from './config.js';
import { startService } from './service.js';

const path = process.env.PLENIPO_CONFIG ?? '/etc/plenipo/config.json';

try {
  const service = await startService(loadConfig(path));
  let stopping = false;
  const stop = (signal: string) => {
    if (stopping) return;
    stopping = true;
    console.log(JSON.stringify({ ts: new Date().toISOString(), level: 'info', msg: 'stopping', signal }));
    service.close().then(
      () => process.exit(0),
      () => process.exit(1),
    );
    setTimeout(() => process.exit(1), 30_000).unref();
  };
  process.on('SIGTERM', () => stop('SIGTERM'));
  process.on('SIGINT', () => stop('SIGINT'));
} catch (e) {
  const msg = e instanceof ConfigError ? `configuration: ${e.message}` : e instanceof Error ? e.message : String(e);
  console.error(JSON.stringify({ ts: new Date().toISOString(), level: 'fatal', msg }));
  process.exit(1);
}
