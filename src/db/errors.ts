export function isUniqueViolation(err: unknown): boolean {
  return err instanceof Error && err.message.includes("UNIQUE constraint failed");
}

export function isForeignKeyViolation(err: unknown): boolean {
  return err instanceof Error && err.message.includes("FOREIGN KEY constraint failed");
}
