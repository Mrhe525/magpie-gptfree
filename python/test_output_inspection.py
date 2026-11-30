import base64
import unittest
from unittest.mock import patch

import image_worker as worker
from test_image_worker import _make_png, _make_rgba_png


class ReturnedImageTests(unittest.TestCase):
    def item(self, data, **options):
        return worker.returned_image_item(data, 'fixture', **options)

    def test_mismatch_delivers_original_once(self):
        data = _make_rgba_png(1, 2, [(0, 0, 0, 255)] * 2)
        with patch.object(worker.OpenAIWebImageClient, 'generate_image') as generate:
            item = self.item(data, output_format='gif', size='2x1', background='transparent')
            generate.assert_not_called()
        self.assertEqual(base64.b64decode(item['b64_json']), data)
        info = item['inspection']
        self.assertEqual((info['actualFormat'], info['width'], info['height'], info['frameCount'], info['hasTransparentPixels']), ('PNG', 1, 2, 1, False))
        self.assertEqual(len(info['warnings']), 4)
        self.assertIn('要求 GIF 动画，收到单帧 PNG', info['warnings'])

    def test_used_alpha(self):
        for index in (0, 1):
            data = _make_png(1, 1, 3, [bytes([0, index << 7])], bit_depth=1, plte=bytes(6), trns=b'\xff\x00')
            self.assertEqual(self.item(data)['inspection']['hasTransparentPixels'], bool(index))
        self.assertTrue(self.item(_make_rgba_png(1, 1, [(0, 0, 0, 127)]))['inspection']['hasTransparentPixels'])

    def test_split_idat_and_16_bit_alpha(self):
        # The two alpha values differ only in the low byte.
        for alpha in (65534, 65535):
            raw = bytes(7) + alpha.to_bytes(2, 'big')
            png = _make_png(1, 1, 6, [raw], bit_depth=16)
            offset = png.index(b'IDAT') - 4
            length = int.from_bytes(png[offset:offset + 4], 'big')
            payload = png[offset + 8:offset + 8 + length]
            split = b''.join(worker._png_chunk(b'IDAT', bytes([b])) for b in payload)
            png = png[:offset] + split + png[offset + 12 + length:]
            self.assertEqual(self.item(png)['inspection']['hasTransparentPixels'], alpha < 65535)

    def test_gif_block_counts(self):
        header = bytes.fromhex('47494638396101000100800000000000ffffff')
        frame = bytes.fromhex('2c0000000001000100000202440100')
        comment = bytes.fromhex('21fe032c3b2100')
        for n in (1, 2):
            gif = header + comment + frame * n + b';'
            info = self.item(gif, output_format='gif')['inspection']
            self.assertEqual((info['actualFormat'], info['frameCount']), ('GIF', n))
            self.assertEqual(bool(info['warnings']), n == 1)
            self.assertIsNone(self.item(gif[:-1])['inspection']['frameCount'])

    def test_unverified_on_truncation_and_budgets(self):
        png = _make_rgba_png(1, 1, [(1, 2, 3, 4)])
        bomb = _make_png(1, 1, 6, [bytes(100000)])
        packed = _make_png(128, 1, 0, [bytes(17)], bit_depth=1)
        with patch.object(worker, 'MAX_PNG_DECODED_BYTES', 128):
            for data in (png[:-1], bomb, packed, b'bad'):
                info = self.item(data)['inspection']
                self.assertIsNone(info['hasTransparentPixels'])
                self.assertTrue(info['warnings'])
