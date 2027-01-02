// Shared by the browser and Worker. The SSH parser validates the decoded key before use.
export function privateKeyEnvelope(pem: string) {
  const match = /^-----BEGIN ((?:OPENSSH |RSA |EC )?PRIVATE KEY)-----\r?\n([A-Za-z0-9+/=\s]+)\r?\n-----END \1-----$/.exec(pem.trim());
  if (!match) return null;
  return { label: match[1], body: match[2] };
}
