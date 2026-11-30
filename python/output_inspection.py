"""Read-only checks on completed image bytes."""
import re
import struct
import zlib


def png_chunks(data):
    view = memoryview(data)
    pos = 8
    while pos + 12 <= len(data):
        length, kind = struct.unpack_from('>I4s', view, pos)
        end = pos + 8 + length
        if end + 4 > len(data):
            break
        if zlib.crc32(view[pos + 4:end]) != struct.unpack_from('>I', view, end)[0]:
            raise ValueError('Invalid PNG checksum')
        yield kind, view[pos + 8:end]
        pos = end + 4
        if kind == b'IEND' and length == 0:
            return
    raise ValueError('Incomplete PNG')


def gif_frames(data):
    def palette_size(flags):
        return 3 << (1 + (flags & 7)) if flags & 128 else 0

    pos = 13 + palette_size(data[10])
    count = 0
    while pos < len(data):
        marker = data[pos]
        if marker == 0x3b:
            return count or None
        if marker == 0x21:
            pos += 2  # extension introducer and label
        elif marker == 0x2c:
            pos += 10 + palette_size(data[pos + 9])
            if not 2 <= data[pos] <= 8 or not data[pos + 1]:
                return None
            pos += 1  # LZW minimum code size
            count += 1
        else:
            return None
        while data[pos]:
            pos += 1 + data[pos]
        pos += 1
    return None


def inspect_output(data, detect, decode, errors, *, output_format=None, size=None, background=None, frame_count=None):
    fmt = width = height = frames = transparent = None
    warnings = []
    try:
        fmt, _, width, height = detect(data)
        if fmt == 'GIF':
            frames = gif_frames(data)
            if frames is None:
                warnings.append('GIF 帧数未验证')
        elif fmt == 'PNG':
            _, _, _, pixels = decode(data, inspect_alpha=True)
            if any(kind == b'acTL' for kind, _ in png_chunks(data)):
                warnings.append('动画 PNG 帧数及透明像素未验证')
            else:
                frames = 1
                transparent = any(a < 255 for a in memoryview(pixels)[3::4])
    except errors:
        warnings.append('未能完整校验图片')

    if fmt and output_format in ('gif', 'png', 'webp', 'jpeg'):
        if output_format == 'gif' and (fmt != 'GIF' or frames == 1):
            warnings.append(f'要求 GIF 动画，收到{"单帧 " if frames == 1 else ""}{fmt}')
        elif fmt != output_format.upper():
            warnings.append(f'要求 {output_format.upper()}，收到 {fmt}')
    match = re.fullmatch(r'\s*([0-9]{1,10})\s*[xX×]\s*([0-9]{1,10})\s*', size or '')
    if match and width and height:
        for label, value, requested in zip(('宽度', '高度'), (width, height), match.groups()):
            if value != int(requested):
                warnings.append(f'要求{label} {requested}，收到 {value}')
    if frame_count and frames is not None and frames != frame_count:
        warnings.append(f'要求 {int(frame_count)} 帧，收到 {frames} 帧')
    if background == 'transparent' and transparent is not True:
        warnings.append('要求透明背景，未发现透明像素' if transparent is False else '透明背景未验证')
    return dict(actualFormat=fmt, width=width, height=height, frameCount=frames,
                hasTransparentPixels=transparent, warnings=warnings)
