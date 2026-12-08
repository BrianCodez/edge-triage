// Replace AWS account IDs with <account>. Used on anything posted publicly
// (pull-request comments); GitHub only masks secrets in logs, not in comments.
export function maskAccountIds(text: string, accountId?: string): string {
  const masked = accountId ? text.split(accountId).join("<account>") : text;
  return masked.replace(/\b\d{12}\b/g, "<account>");
}
