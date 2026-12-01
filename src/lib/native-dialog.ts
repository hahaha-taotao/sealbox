let depth = 0;
let closedAt = 0;
const GRACE_MS = 400;

// 系统文件框是应用窗口的子窗口，弹出时会让窗口失焦。那种失焦不是用户离开。
export async function withNativeDialog<T>(run: () => Promise<T>): Promise<T> {
  depth += 1;
  try {
    return await run();
  } finally {
    depth -= 1;
    closedAt = Date.now();
  }
}

export function nativeDialogInFlight() {
  return depth > 0 || Date.now() - closedAt < GRACE_MS;
}
