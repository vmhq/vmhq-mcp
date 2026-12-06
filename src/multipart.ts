/**
 * Multipart/form-data payload detection and FormData construction for upstream
 * requests marked with `{ _multipart: true }`.
 */

type MultipartScalar = string | number | boolean;
type MultipartBase64FileField = { _base64: string; filename: string; contentType?: string };
type MultipartBytesFileField = { _bytes: Uint8Array; filename: string; contentType?: string };
type MultipartFileField = MultipartBase64FileField | MultipartBytesFileField;
type MultipartField = MultipartScalar | MultipartScalar[] | MultipartFileField;
export type MultipartBody = { _multipart: true } & Record<string, MultipartField | true>;

function isFileField(value: unknown): value is MultipartFileField {
  return value !== null && typeof value === "object" && "filename" in value && ("_base64" in value || "_bytes" in value);
}

function fileFieldBytes(value: MultipartFileField): Buffer {
  if ("_bytes" in value) {
    return Buffer.from(value._bytes);
  }

  return Buffer.from(value._base64, "base64");
}

export function isMultipartBody(body: unknown): body is MultipartBody {
  return body !== null && typeof body === "object" && "_multipart" in body && (body as Record<string, unknown>)["_multipart"] === true;
}

export function buildFormData(body: MultipartBody): FormData {
  const fd = new FormData();

  for (const [key, value] of Object.entries(body)) {
    if (key === "_multipart") continue;

    if (isFileField(value)) {
      const bytes = fileFieldBytes(value);
      const arrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      const blob = new Blob([arrayBuffer], { type: value.contentType ?? "application/octet-stream" });
      fd.append(key, blob, value.filename);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        fd.append(key, String(item));
      }
    } else {
      fd.append(key, String(value));
    }
  }

  return fd;
}
