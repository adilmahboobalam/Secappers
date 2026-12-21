// Android's back button closes the top sheet or dialog first, then goes up a folder.
const stack: (() => void)[] = [];

export function pushBack(close: () => void): () => void {
  stack.push(close);
  return () => {
    const i = stack.lastIndexOf(close);
    if (i >= 0) stack.splice(i, 1);
  };
}

/** Runs the newest back handler. False when there is none. */
export function handleBack(): boolean {
  const close = stack.pop();
  if (!close) return false;
  close();
  return true;
}
