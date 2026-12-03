#!/usr/bin/env python3
"""macOS PlayCover 版《蓝色星原：旅谣》的抽卡记录导出脚本，导出格式为 UIGF v4.2 JSON 文件

> sudo python3 promilia2uigf.py

UID 默认留空，--uid 手动指定
游戏目录默认使用当前用户的 PlayCover 安装目录，--app 手动指定
脚本采集超时时间默认 900 秒，--timeout 手动指定，最长 86400 秒
"""

import argparse
import collections
import contextlib
import ctypes
import hashlib
import json
import os
import pwd
import re
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

APP_NAME = 'AstrionyxExporter'
APP_VERSION = '1.0.5'
GAME_KEY = 'azur_promilia'
EXPECTED_UUID = 'd8decc3a-40c1-32dd-aab7-819e28f0a66d'
EXPECTED_EXECUTABLE_SUFFIX = '/Library/Containers/io.playcover.PlayCover/Applications/com.manjuu.promilia.ios.app/AzurPromilia'
QUERY_TYPES = (1, 2, 8, 9, 10)
QUERY_NAMES = {1: '弦定观测', 2: '羁点观测', 8: '新手观测', 9: '角色常驻', 10: '灵子常驻'}
CYAN, GREEN, YELLOW, RED = 36, 32, 33, 31
BEIJING = timezone(timedelta(hours=8))
LAYOUT = {'play_type_info_slot_rva': 0x1a07bbe8}
MMAP_AES_KEY = bytes.fromhex('c622794f63860f3c6e18132e2f08892aff235ae89110595c1f1e3092c81cf297')
MMAP_AES_IV = bytes.fromhex('9774562a1898c9f71b4a3a0af29edfeb')
MMAP_CONTENT_START = 4120
MAX_RESOURCE_READ = 4 * 1024 * 1024


class TaskRead:
    def __init__(self, pid):
        self.pid = pid
        self.library = ctypes.CDLL(None, use_errno=True)
        self.self_port = ctypes.c_uint32.in_dll(self.library, 'mach_task_self_').value
        self.port = ctypes.c_uint32()
        bindings = {
            'task_read_for_pid': [ctypes.c_uint32, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32)],
            'mach_vm_read_overwrite': [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64)],
            'task_info': [ctypes.c_uint32, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)],
            'mach_port_deallocate': [ctypes.c_uint32, ctypes.c_uint32],
            'csops': [ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t],
        }
        for name, argument_types in bindings.items():
            function = getattr(self.library, name)
            function.argtypes = argument_types
            function.restype = ctypes.c_int
        code = self.library.task_read_for_pid(self.self_port, pid, ctypes.byref(self.port))
        if code != 0 or self.port.value == 0:
            error = ctypes.get_errno()
            raise PermissionError(error, f'task_read_for_pid denied (return={code}, errno={error})')

    def close(self):
        if self.port.value:
            self.library.mach_port_deallocate(self.self_port, self.port.value)
            self.port.value = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def read(self, address, length):
        if not self.port.value or address <= 0 or not 0 < length <= 1_048_576:
            raise ValueError('Invalid bounded read')
        destination = ctypes.create_string_buffer(length)
        actual = ctypes.c_uint64()
        code = self.library.mach_vm_read_overwrite(self.port.value, address, length, ctypes.addressof(destination), ctypes.byref(actual))
        if code != 0 or actual.value != length:
            raise OSError(f'mach_vm_read failed (return={code}, bytes={actual.value})')
        return destination.raw

    def cstring(self, address, maximum=1024):
        data = bytearray()
        page_size = os.sysconf('SC_PAGE_SIZE')
        while len(data) < maximum:
            cursor = address + len(data)
            length = min(maximum - len(data), page_size - cursor % page_size)
            part = self.read(cursor, length)
            ending = part.find(b'\0')
            if ending >= 0:
                data.extend(part[:ending])
                return data.decode('utf-8', 'replace')
            data.extend(part)
        raise ValueError('Unterminated bounded string')

    def dyld_images(self):
        output = (ctypes.c_uint32 * 6)()
        count = ctypes.c_uint32(6)
        code = self.library.task_info(self.port.value, 17, ctypes.byref(output), ctypes.byref(count))
        if code != 0:
            raise OSError(f'TASK_DYLD_INFO failed (return={code})')
        address, size, format_value = struct.unpack_from('<QQI', bytes(output))
        if format_value != 1 or size < 16:
            raise ValueError('Expected 64-bit dyld image information')
        version, image_count, image_array = struct.unpack('<IIQ', self.read(address, 16))
        if not 0 < image_count <= 4096 or not image_array:
            raise ValueError('Invalid dyld image array')
        array = self.read(image_array, image_count * 24)
        images = []
        for base, path_address, modified in struct.iter_unpack('<QQQ', array):
            if base and path_address:
                try:
                    path = self.cstring(path_address)
                except (OSError, ValueError):
                    continue
                images.append({'base': base, 'path': path})
        return images

    def signature_status(self):
        flags = ctypes.c_uint32()
        code = self.library.csops(self.pid, 0, ctypes.byref(flags), ctypes.sizeof(flags))
        if code != 0:
            raise OSError(f'csops status read failed (errno={ctypes.get_errno()})')
        return flags.value


CLASS_NAMES = {
    'play': ('Azur.Gameplay.Core.Play', 'AzurPlay'),
    'manager': ('Azur.Gameplay.PlayerModule', 'GachaManager'),
    'response': ('Protocal.Cs', 'SCGachaHistoryNtf'),
    'history_item': ('Protocal.Cs', 'GachaHistoryItem'),
    'reward': ('Protocal.Cs', 'RewardItemInfo'),
    'dictionary': ('System.Collections.Generic', 'Dictionary`2'),
    'list': ('System.Collections.Generic', 'List`1'),
}


FIELD_OFFSETS = {
    'play': {'m_AzurPlaysDict': 8},
    'manager': {'gachaHistoryRsp': 0x58, 'currentGachaType': 0x70},
    'response': {'<items>k__BackingField': 0x20, '__pbn__totalCount': 0x28,
                 '__pbn__nextCursor': 0x38, '__pbn__hasMore': 0x48},
    'history_item': {'__pbn__recordId': 0x20, '<items>k__BackingField': 0x30,
                     '__pbn__poolId': 0x38, '__pbn__gachaTime': 0x40},
    'reward': {'__pbn__itemType': 0x20, '__pbn__itemId': 0x28, '__pbn__itemNum': 0x30},
    'dictionary': {'_entries': 0x18, '_count': 0x20, '_freeList': 0x24,
                   '_freeCount': 0x28, '_version': 0x2c},
    'list': {'_items': 0x10, '_size': 0x18, '_version': 0x1c},
}


class LayoutError(ValueError):
    pass


class Unavailable(ValueError):
    pass


class UnstableSnapshot(ValueError):
    pass


def notice(message, color, *, file=None):
    stream = sys.stdout if file is None else file
    if stream.isatty() and 'NO_COLOR' not in os.environ and os.environ.get('TERM') != 'dumb':
        message = f'\033[{color}m{message}\033[0m'
    print(message, file=stream, flush=True)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def save_uigf(document):
    target = Path(__file__).resolve().with_name('azur_promilia_gacha_records_all_uigf.json')
    descriptor, temporary = tempfile.mkstemp(prefix='.uigf-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
            json.dump(document, output, ensure_ascii=False, indent=2)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        path = target
        while True:
            try:
                os.link(temporary, path)
                return path
            except FileExistsError:
                stamp = datetime.now(BEIJING).strftime('%Y%m%d-%H%M%S-%f')
                path = target.with_name(f'{target.stem}-{stamp}.json')
    finally:
        os.unlink(temporary)


class Snapshot:
    def __init__(self, task):
        self.task = task
        self.ranges = {}
        self.size = 0

    def read(self, address, length):
        if not address or not 0 < length <= 1_048_576:
            raise LayoutError('Invalid bounded object read')
        key = (address, length)
        if key not in self.ranges:
            if self.size + length > 2_097_152:
                raise LayoutError('Scoped snapshot read budget exceeded')
            self.ranges[key] = self.task.read(address, length)
            self.size += length
        return self.ranges[key]

    def pointer(self, address):
        value = struct.unpack('<Q', self.read(address, 8))[0]
        if value and (value & 7 or value >= 0x0001000000000000):
            raise LayoutError('Invalid aligned object pointer')
        return value

    def string(self, address):
        data = bytearray()
        page_size = os.sysconf('SC_PAGE_SIZE')
        while len(data) < 256:
            cursor = address + len(data)
            part = self.read(cursor, min(64, 256 - len(data), page_size - cursor % page_size))
            ending = part.find(b'\0')
            if ending >= 0:
                data.extend(part[:ending])
                return data.decode('utf-8', 'strict')
            data.extend(part)
        raise LayoutError('Class name exceeds its bounded length')

    def class_name(self, address):
        if not address:
            raise LayoutError('Null runtime class')
        header = self.read(address, 0x28)
        name, namespace = struct.unpack_from('<QQ', header, 0x10)
        return self.string(namespace), self.string(name)

    def verify(self):
        for (address, length), original in reversed(list(self.ranges.items())):
            if self.task.read(address, length) != original:
                raise UnstableSnapshot('Referenced objects changed during collection')


class HistoryReader:
    def __init__(self, task, base, layout):
        self.task = task
        self.base = base
        self.layout = layout

    def check_class(self, view, pointer, role):
        actual_name = view.class_name(pointer)
        if actual_name != CLASS_NAMES[role]:
            raise LayoutError('Runtime class identity mismatch: {} is {}'.format(role, '.'.join(actual_name)))
        fields = view.pointer(pointer + 0x80)
        count = struct.unpack('<H', view.read(pointer + 0x124, 2))[0]
        if not fields or not count:
            raise Unavailable('Runtime field metadata not populated: ' + role)
        if count > 256:
            raise LayoutError('Runtime field count exceeds the scoped bound: ' + role)
        rows = view.read(fields, count * 0x20)
        offsets = {}
        for offset in range(0, len(rows), 0x20):
            name = struct.unpack_from('<Q', rows, offset)[0]
            value = struct.unpack_from('<i', rows, offset + 0x18)[0]
            offsets[view.string(name)] = value
        for name, offset in FIELD_OFFSETS[role].items():
            if offsets.get(name) != offset:
                raise LayoutError('Runtime field offset mismatch: {}.{} expected {}, observed {}'.format(
                    role, name, offset, offsets.get(name)))
        return pointer

    def list_items(self, view, address, maximum):
        if not address:
            return []
        header = view.read(address, 0x20)
        runtime_class = struct.unpack_from('<Q', header)[0]
        self.check_class(view, runtime_class, 'list')
        array, count, version = struct.unpack_from('<Qii', header, 0x10)
        if not 0 <= count <= maximum:
            raise LayoutError('List size exceeds the scoped bound')
        if not array:
            if count:
                raise LayoutError('Nonempty List without an array')
            return []
        array_header = view.read(array, 0x20)
        bounds, capacity = struct.unpack_from('<QQ', array_header, 0x10)
        if bounds or capacity > 16384 or count > capacity:
            raise LayoutError('List size exceeds a valid vector array capacity')
        if not count:
            return []
        return [row[0] for row in struct.iter_unpack('<Q', view.read(array + 0x20, count * 8))]

    def capture(self):
        view = Snapshot(self.task)
        slot = self.base + self.layout['play_type_info_slot_rva']
        value = struct.unpack('<Q', view.read(slot, 8))[0]
        if not value or value & 1:
            raise Unavailable('AzurPlay TypeInfo has not been initialized')
        play = self.check_class(view, view.pointer(slot), 'play')
        static = view.pointer(play + 0xb8)
        if not static:
            raise Unavailable('AzurPlay static data not available')
        dictionary = view.pointer(static + 8)
        if not dictionary:
            raise Unavailable('Play container not initialized')
        header = view.read(dictionary, 0x30)
        self.check_class(view, struct.unpack_from('<Q', header)[0], 'dictionary')
        entries = struct.unpack_from('<Q', header, 0x18)[0]
        count, free_list, free_count, version = struct.unpack_from('<4i', header, 0x20)
        if not entries or not 0 < count <= 8192 or not 0 <= free_count <= count:
            raise LayoutError('Invalid play container bounds')
        capacity = struct.unpack_from('<Q', view.read(entries, 0x20), 0x18)[0]
        if not count <= capacity <= 8192:
            raise LayoutError('Play container entries exceed array capacity')
        managers = []
        data = view.read(entries + 0x20, count * 0x18)
        for hash_code, next_index, key, value in struct.iter_unpack('<iiQQ', data):
            if hash_code >= 0 and value:
                runtime_class = view.pointer(value)
                if view.class_name(runtime_class) == CLASS_NAMES['manager']:
                    self.check_class(view, runtime_class, 'manager')
                    managers.append(value)
        if len(managers) != 1:
            raise LayoutError('Expected one retained GachaManager in the play container')
        manager = managers[0]
        response = view.pointer(manager + 0x58)
        query_type = struct.unpack('<i', view.read(manager + 0x70, 4))[0]
        if not response:
            view.verify()
            return None
        response_header = view.read(response, 0x50)
        self.check_class(view, struct.unpack_from('<Q', response_header)[0], 'response')
        item_list = struct.unpack_from('<Q', response_header, 0x20)[0]
        total = struct.unpack_from('<Q', response_header, 0x30)[0]
        cursor = struct.unpack_from('<Q', response_header, 0x40)[0]
        has_more = response_header[0x49]
        if has_more not in (0, 1) or total > 10_000_000 or query_type < 0:
            raise LayoutError('Invalid history pagination fields')
        item_addresses = self.list_items(view, item_list, 4096)
        records = []
        identities = set()
        for item in item_addresses:
            item_header = view.read(item, 0x50)
            self.check_class(view, struct.unpack_from('<Q', item_header)[0], 'history_item')
            record_id, rewards_list = struct.unpack_from('<QQ', item_header, 0x28)
            pool_id = struct.unpack_from('<I', item_header, 0x3c)[0]
            gacha_time = struct.unpack_from('<Q', item_header, 0x48)[0]
            if not record_id or pool_id <= 0 or not gacha_time:
                raise LayoutError('Invalid history identity or timestamp')
            identity = (pool_id, record_id)
            if identity in identities:
                raise LayoutError('Duplicate raw history identity within one page')
            identities.add(identity)
            rewards = []
            for reward in self.list_items(view, rewards_list, 128):
                reward_header = view.read(reward, 0x38)
                self.check_class(view, struct.unpack_from('<Q', reward_header)[0], 'reward')
                item_type = struct.unpack_from('<I', reward_header, 0x24)[0]
                item_id = struct.unpack_from('<I', reward_header, 0x2c)[0]
                item_num = struct.unpack_from('<I', reward_header, 0x34)[0]
                rewards.append({'itemType': item_type, 'itemId': item_id, 'itemNum': item_num})
            if not rewards:
                raise LayoutError('History item has no structured rewards')
            records.append({
                'recordId': str(record_id), 'poolId': pool_id,
                'gachaTime': str(gacha_time), 'rewards': rewards,
            })
        if total < len(records) or has_more and not records:
            raise LayoutError('History count and pagination disagree')
        view.verify()
        return {
            'response_address': response,
            'page': {
                'queryGachaType': query_type, 'totalCount': str(total),
                'nextCursor': str(cursor), 'hasMore': bool(has_more), 'records': records,
            },
        }


def image_uuid(task, base):
    header = struct.unpack('<8I', task.read(base, 32))
    if header[0] != 0xFEEDFACF or not 0 < header[5] <= 65536:
        raise LayoutError('Unexpected framework Mach-O header')
    commands = task.read(base + 32, header[5])
    cursor = 0
    identifier = None
    for _ in range(header[4]):
        command, length = struct.unpack_from('<II', commands, cursor)
        if length < 8 or cursor + length > len(commands):
            raise LayoutError('Invalid framework load command')
        if command == 0x1b and length == 24:
            identifier = str(uuid.UUID(bytes=commands[cursor + 8:cursor + 24]))
        cursor += length
    if cursor != len(commands):
        raise LayoutError('Incomplete framework command traversal')
    return identifier

class MMapResource:
    def __init__(self, path):
        self.path = Path(path)
        self.file = self.path.open('rb')
        try:
            self.initial_stat = os.fstat(self.file.fileno())
            self.size = self.initial_stat.st_size
            if not MMAP_CONTENT_START + 4 <= self.size <= 256 * 1024 * 1024:
                raise ValueError('资源大小超出已核实范围：' + str(self.path))
            header = os.pread(self.file.fileno(), MMAP_CONTENT_START, 0)
            if len(header) != MMAP_CONTENT_START or struct.unpack_from('<II', header) != (1, 4112):
                raise ValueError('不是已核实的 MMap 资源：' + str(self.path))
            library = ctypes.CDLL('/usr/lib/system/libcommonCrypto.dylib')
            crypt = library.CCCrypt
            crypt.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                              ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                              ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                              ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
            crypt.restype = ctypes.c_int32
            destination = ctypes.create_string_buffer(4128)
            actual = ctypes.c_size_t()
            status = crypt(1, 0, 1, MMAP_AES_KEY, len(MMAP_AES_KEY), MMAP_AES_IV,
                           header[8:], 4112, destination, len(destination), ctypes.byref(actual))
            if status != 0 or actual.value != 4096:
                raise ValueError('资源头的 AES 校验失败：' + str(self.path))
            self.key = destination.raw[:actual.value]
            self.repeated_key = self.key + self.key
        except BaseException:
            self.file.close()
            raise

    def close(self):
        self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def read(self, offset, length):
        if (not isinstance(offset, int) or not isinstance(length, int)
                or offset < MMAP_CONTENT_START or not 0 <= length <= MAX_RESOURCE_READ
                or offset + length > self.size):
            raise ValueError('资源读取超出正文或有界范围')
        raw = os.pread(self.file.fileno(), length, offset)
        if len(raw) != length:
            raise ValueError('资源在读取期间被截断')
        result = bytearray(length)
        consumed = 0
        while consumed < length:
            physical = offset + consumed
            size = min(4096 - (physical & 4095), length - consumed)
            key_start = (self.key[(physical >> 12) & 255] + (physical & 4095)) & 4095
            mask = self.repeated_key[key_start:key_start + size]
            segment = raw[consumed:consumed + size]
            result[consumed:consumed + size] = (
                int.from_bytes(segment, 'little') ^ int.from_bytes(mask, 'little')
            ).to_bytes(size, 'little')
            consumed += size
        return bytes(result)

    def verify(self):
        def signature(value):
            return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns
        if (signature(os.fstat(self.file.fileno())) != signature(self.initial_stat)
                or signature(self.path.stat()) != signature(self.initial_stat)):
            raise ValueError('资源在解析期间发生变化，请等更新结束后重新运行')

class VStringPool:
    def __init__(self, resource):
        self.resource = resource
        head = struct.unpack('<6I', resource.read(MMAP_CONTENT_START, 24))
        size, start, offsets, hashes, buckets, count = head
        if (start != MMAP_CONTENT_START or offsets != start + 24
                or not 0 < count <= 3000000 or not count <= buckets <= 6000000
                or hashes != offsets + buckets * 4 or not hashes < start + size < resource.size):
            raise ValueError('VStringHashWR 头结构不符')
        string_start = start + size
        size, start, offsets, strings, string_count = struct.unpack('<5I', resource.read(string_start, 20))
        if (start != string_start or offsets != start + 20 or string_count != count
                or strings != offsets + count * 4 or start + size != resource.size):
            raise ValueError('VStringWR 头结构不符')
        self.count, self.offsets, self.strings = count, offsets, strings
        self.cache = {}
        if self.get(1) != 'Assets/ResourcesAssets/Config/VString/vstring.bytes':
            raise ValueError('字符串池来源路径与已核实资源不符')

    def get(self, key):
        if not isinstance(key, int) or not 0 <= key < self.count:
            raise ValueError('VString 索引超出字符串池')
        if key in self.cache:
            return self.cache[key]
        offset, = struct.unpack('<I', self.resource.read(self.offsets + key * 4, 4))
        if not self.strings <= offset <= self.resource.size - 4:
            raise ValueError('VString 偏移超出字符串正文')
        length, = struct.unpack('<i', self.resource.read(offset, 4))
        if not -1 <= length <= 1024 * 1024:
            raise ValueError('VString 长度超出有界范围')
        end = offset + 4 + max(length, 0)
        if key + 1 < self.count:
            following, = struct.unpack('<I', self.resource.read(self.offsets + (key + 1) * 4, 4))
            if end != following:
                raise ValueError('VString 长度与下一条偏移不一致')
        elif end != self.resource.size:
            raise ValueError('字符串池末条长度不符')
        value = None if length == -1 else self.resource.read(offset + 4, length).decode('utf-8', 'strict')
        self.cache[key] = value
        return value


class TemplateTable:
    def __init__(self, resource, offset, key_field='id'):
        length, = struct.unpack('<I', resource.read(offset, 4))
        if not 36 <= length <= MAX_RESOURCE_READ:
            raise ValueError('资源表长度超出有界范围')
        data = resource.read(offset + 4, length)
        if data[:8] != b'LRGB1001':
            raise ValueError('只支持已核实的 LRGB1001 资源表')
        columns, rows, fingerprint, comments, type_length, name_length = struct.unpack_from('>6I', data, 8)
        data_length, = struct.unpack_from('<I', data, 32)
        if not 1 <= columns <= 256 or not 3 <= rows <= 100003 or fingerprint != 32:
            raise ValueError('资源表列数、行数或指纹长度不符')
        if not re.fullmatch(b'[0-9a-f]{32}', data[36:36 + fingerprint]):
            raise ValueError('资源表指纹格式无效')
        position = 36 + fingerprint + comments

        def strings(count, declared_length):
            nonlocal position
            start = position
            end = start + declared_length
            if not start <= end <= len(data):
                raise ValueError('资源表字段区长度无效')
            result = []
            for _ in range(count):
                if position >= end:
                    raise ValueError('资源表字段字符串被截断')
                tag = data[position]
                position += 1
                length_bytes = tag >> 4
                if tag & 15 != 6 or not 1 <= length_bytes <= 4 or position + length_bytes > end:
                    raise ValueError('资源表字段字符串标签不符')
                size = int.from_bytes(data[position:position + length_bytes], 'big')
                position += length_bytes
                if not 0 < size <= 1024 or position + size > end:
                    raise ValueError('资源表字段字符串长度无效')
                result.append(data[position:position + size].decode('utf-8', 'strict'))
                position += size
            if position != end:
                raise ValueError('资源表字段区未被完整解析')
            return result

        self.types = strings(columns, type_length)
        self.fields = strings(columns, name_length)
        if len(set(self.fields)) != columns or self.fields[0] != key_field or self.types[0] not in ('int', 'int64'):
            raise ValueError('资源表的主键或字段名不符')
        if not set(self.types) <= {'int', 'int64', 'string', 'float'}:
            raise ValueError('资源表出现未核实的列类型')
        if position + 8 > len(data):
            raise ValueError('资源表的数据索引被截断')
        self.row_width, id_bytes = struct.unpack_from('<II', data, position)
        position += 8
        id_width = 8 if self.types[0] == 'int64' else 4
        self.row_count = rows - 3
        self.offsets = []
        width = 0
        for kind in self.types:
            self.offsets.append(width)
            width += 8 if kind == 'int64' else 4
        if (self.row_width != width or id_bytes != self.row_count * id_width
                or data_length != self.row_count * width or position + id_bytes + data_length != len(data)):
            raise ValueError('资源表的行宽、ID 索引或逐行数据长度不符')
        fmt = '<' + str(self.row_count) + ('q' if id_width == 8 else 'i')
        self.ids = struct.unpack_from(fmt, data, position)
        if len(set(self.ids)) != len(self.ids):
            raise ValueError('资源表出现重复主键')
        self.data = data
        self.data_start = position + id_bytes
        for index, identity in enumerate(self.ids):
            value, = struct.unpack_from('<q' if id_width == 8 else '<i', data, self.data_start + index * width)
            if value != identity:
                raise ValueError('资源表主键索引与行内主键不一致')

    def select(self, fields):
        selected = []
        for field in fields:
            if field not in self.fields:
                raise ValueError('资源表缺少必要字段：' + field)
            index = self.fields.index(field)
            selected.append((field, self.offsets[index], self.types[index]))
        for index in range(self.row_count):
            result = {}
            for field, offset, kind in selected:
                fmt = '<q' if kind == 'int64' else '<f' if kind == 'float' else '<i'
                result[field], = struct.unpack_from(fmt, self.data, self.data_start + index * self.row_width + offset)
            yield result


class TableBundle:
    def __init__(self, resource):
        self.resource = resource
        position = MMAP_CONTENT_START

        def integer():
            nonlocal position
            number, = struct.unpack('<I', resource.read(position, 4))
            position += 4
            return number

        def string():
            nonlocal position
            length = integer()
            if not 0 < length <= 128:
                raise ValueError('表目录字符串长度无效')
            value = resource.read(position, length).decode('ascii', 'strict')
            position += length
            if any(ord(char) < 33 or ord(char) > 126 for char in value):
                raise ValueError('表目录字符串含有控制字符')
            return value

        def directory():
            count = integer()
            if not 0 < count <= 10000:
                raise ValueError('表目录数量无效')
            result = {}
            for _ in range(count):
                name, offset = string(), integer()
                if name in result:
                    raise ValueError('表目录出现重复名称')
                result[name] = offset
            return result

        self.tables = directory()
        count = integer()
        if not 1 <= count <= 32:
            raise ValueError('语言目录数量无效')
        self.languages = {}
        for _ in range(count):
            name = string()
            if name in self.languages:
                raise ValueError('语言目录出现重复名称')
            self.languages[name] = directory()
        all_offsets = list(self.tables.values()) + [value for table in self.languages.values() for value in table.values()]
        if min(all_offsets) != position or any(value >= resource.size - 40 for value in all_offsets):
            raise ValueError('表目录偏移与正文边界不符')
        if not {'hero', 'soulessence', 'common_item'} <= set(self.tables) or 'chs' not in self.languages:
            raise ValueError('缺少必要物品表或简体中文语言表')
        self.directory_end = position

    def table(self, name, language=None, key_field='id'):
        directory = self.tables if language is None else self.languages.get(language, {})
        if name not in directory:
            raise ValueError('未找到资源表：' + str(language or '') + ':' + name)
        return TemplateTable(self.resource, directory[name], key_field=key_field)


def resource_index(folder):
    manifests = []
    for path in (folder / 'ManifestFiles').glob('00_*.bytes'):
        match = re.fullmatch(re.escape('00_' + folder.name + '_') + r'([0-9]+)\.bytes', path.name)
        if match:
            manifests.append((int(match.group(1)), path))
    if manifests:
        version, path = max(manifests)
        with path.open('rb') as source:
            data = source.read(32 * 1024 * 1024 + 1)
        if len(data) > 32 * 1024 * 1024:
            raise ValueError('资源清单超出读取范围：' + str(path))
        with path.with_suffix('.hash').open('rb') as source:
            expected_hash = source.read(128).strip()
        if not re.fullmatch(b'[0-9a-f]{32}', expected_hash) or hashlib.md5(data).hexdigest().encode() != expected_hash:
            raise ValueError('资源清单校验失败，请等热更新完成后重试：' + str(path))
        position = 0

        def take(length):
            nonlocal position
            if length < 0 or position + length > len(data):
                raise ValueError('资源清单被截断：' + str(path))
            start = position
            position += length
            return data[start:position]

        def integer():
            return struct.unpack('<I', take(4))[0]

        def string():
            length, = struct.unpack('<H', take(2))
            return take(length).decode('utf-8', 'strict')

        if (integer() != 0x594f4f or string() != '2.3.1' or take(3) != b'\x00\x01\x00'
                or integer() != 0 or integer() != 3 or string() != 'RawFileBuildPipeline'):
            raise ValueError('资源清单格式与已核实的客户端不符：' + str(path))
        if string() != folder.name or string() != str(version):
            raise ValueError('资源清单的包名或版本与文件名不一致：' + str(path))
        string()
        # 客户端的 2.3.1 清单使用定长记录和独立索引，不是 YooAsset 上游的逐字段字符串格式。
        asset_count = integer()
        take(asset_count * 24)
        if integer() != 0:
            raise ValueError('原始资源清单包含未核实的资产依赖：' + str(path))
        bundle_count = integer()
        bundles = []
        for index in range(bundle_count):
            size, checksum, bundle_index = struct.unpack_from('<QII', take(56))
            if size == 0 or bundle_index != index:
                raise ValueError('资源清单的文件长度或索引无效：' + str(path))
            bundles.append((size, checksum))
        if integer() != 0 or integer() != bundle_count:
            raise ValueError('资源清单的依赖或哈希索引不符：' + str(path))
        take(bundle_count * 16)
        if integer() != bundle_count:
            raise ValueError('资源清单的文件索引数量不符：' + str(path))
        files = []
        for _ in range(bundle_count):
            size, _, checksum = struct.unpack_from('<QII', take(48), 32)
            files.append((size, checksum))
        if position != len(data) or collections.Counter(files) != collections.Counter(bundles):
            raise ValueError('资源清单的文件索引校验失败：' + str(path))
        return str(version), frozenset(bundles)
    catalog = folder / 'BuildinCatalog.json'
    if catalog.is_file():
        if catalog.stat().st_size > 32 * 1024 * 1024:
            raise ValueError('JSON 文件超出读取范围：' + str(catalog))
        with catalog.open(encoding='utf-8') as source:
            return str(json.load(source)['PackageVersion']), None
    raise ValueError('资源目录缺少版本依据：' + str(folder))


def load_local_mapping(app, home):
    notice('正在从本机资源读取中文名称、稀有度和卡池类别', CYAN)
    app, home = Path(app), Path(home)
    roots = [home / 'Library/Containers/com.manjuu.promilia.ios/Data/Documents/.res', app / 'Data/Raw/.res']
    with contextlib.ExitStack() as stack:
        chosen = None
        for root in roots:
            candidates = {'strings': [], 'tables': []}
            indexes = {}
            for package in ('raw_base_package', 'raw_streaming_package'):
                folder = root / package
                if not folder.is_dir():
                    continue
                indexes[folder] = resource_index(folder)
                _, fingerprints = indexes[folder]
                source = folder / 'BundleFiles' if (folder / 'BundleFiles').is_dir() else folder
                for path in sorted(source.glob('*.r')):
                    with path.open('rb') as reader:
                        header = reader.read(8)
                    if header != b'\x01\x00\x00\x00\x10\x10\x00\x00':
                        continue
                    resource = MMapResource(path)
                    try:
                        prefix = resource.read(MMAP_CONTENT_START, 32)
                        role = None
                        if package == 'raw_base_package' and struct.unpack_from('<II', prefix, 4) == (4120, 4144):
                            role = 'strings'
                        elif package == 'raw_streaming_package':
                            count, length = struct.unpack_from('<II', prefix)
                            if 0 < count <= 10000 and 0 < length <= 24 and prefix[8:8 + length].isascii():
                                role = 'tables'
                        if role is None:
                            continue
                        if fingerprints is not None:
                            if not any(size == resource.size for size, _ in fingerprints):
                                continue
                            checksum = 0
                            for offset in range(0, resource.size, MAX_RESOURCE_READ):
                                block = os.pread(resource.file.fileno(), min(MAX_RESOURCE_READ, resource.size - offset), offset)
                                checksum = zlib.crc32(block, checksum)
                            if (resource.size, checksum) not in fingerprints:
                                continue
                        candidates[role].append((resource, folder))
                        stack.enter_context(resource)
                        resource = None
                    finally:
                        if resource is not None:
                            resource.close()
            if not indexes:
                continue
            if any(len(values) != 1 for values in candidates.values()):
                raise ValueError('当前资源清单未找到完整且唯一的字符串池和表数据，请等热更新完成后重试：' + str(root))
            chosen = candidates
            break
        if chosen is None:
            raise ValueError('未找到游戏的 MMap 表和字符串池；请确认完整更新已结束')
        string_resource, string_folder = chosen['strings'][0]
        table_resource, table_folder = chosen['tables'][0]
        pool, bundle = VStringPool(string_resource), TableBundle(table_resource)
        if indexes[string_folder][0] != indexes[table_folder][0]:
            raise ValueError('表数据和字符串池的资源版本不同，未进行跨版本拼接')
        gacha = bundle.table('gacha', key_field='gachaId')
        if gacha.fields[:2] != ['gachaId', 'gachaType'] or gacha.types[:2] != ['int', 'int']:
            raise ValueError('卡池资源表的主键和类别字段不符')
        pool_types = {str(row['gachaId']): row['gachaType'] for row in gacha.select(['gachaId', 'gachaType'])}
        if set(pool_types.values()) != set(QUERY_TYPES):
            raise ValueError('卡池资源表的类别超出已核实范围')
        items = {}
        for name, res_type, label, rarity_column in [('hero', 1, '角色', 5), ('soulessence', 9, '灵子', 2)]:
            table, language = bundle.table(name), bundle.table(name, 'chs')
            if (table.fields[1] != 'name' or table.fields[rarity_column] != 'rarity'
                    or table.types[1] != 'string' or table.types[rarity_column] != 'int'
                    or table.types[0] != 'int' or language.fields != ['id', 'value']
                    or language.types != ['int64', 'string']):
                raise ValueError('物品或语言表字段与已核实客户端不符：' + name)
            translated = {row['id']: pool.get(row['value']) for row in language.select(['id', 'value'])}
            for row in table.select(['id', 'name', 'rarity']):
                language_text = pool.get(row['name'])
                if not language_text or not re.fullmatch('[0-9]+', language_text):
                    raise ValueError('物品名称语言索引无效：' + name + ':' + str(row['id']))
                language_id = int(language_text)
                if language_id not in translated:
                    raise ValueError('物品名称语言索引未出现在中文表中')
                raw_rarity = row['rarity']
                if not 0 <= raw_rarity <= 4:
                    raise ValueError('物品稀有度超出已核实范围')
                items['{}:{}'.format(res_type, row['id'])] = {
                    'name': translated[language_id], 'itemType': label, 'rarity': raw_rarity + 1}
        string_resource.verify()
        table_resource.verify()
        if any(resource_index(folder) != index for folder, index in indexes.items()):
            raise ValueError('资源清单在解析期间发生变化，请等热更新结束后重新运行')
        notice('已核对本机资源版本：' + indexes[string_folder][0], GREEN)
        return {'items': items, 'poolTypes': pool_types}


def decimal(value, label, maximum=None):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(label + '必须是十进制整数或字符串')
    text = str(value)
    if not text or not text.isascii() or not text.isdecimal():
        raise ValueError(label + '不是有效的十进制整数')
    number = int(text)
    if maximum is not None and number > maximum:
        raise ValueError(label + '超过允许范围')
    return number


def generate_unique_id(timestamp, gacha_type, draw_number):
    if isinstance(timestamp, bool) or not isinstance(timestamp, int):
        raise ValueError('时间戳必须是整数')
    if isinstance(draw_number, bool) or not isinstance(draw_number, int):
        raise ValueError('同秒抽取位置必须是整数')
    text = str(gacha_type).strip()
    if not re.fullmatch('[+-]?[0-9]+', text):
        raise ValueError('卡池类型必须是十进制整数')
    pool = int(text, 10)
    if not 0 <= pool < 10000 or not 0 <= draw_number < 100000:
        raise ValueError('卡池或抽取位置超出共享核心的 ID 范围')
    if not 0 <= timestamp <= 9223372036854775807 // 1000000000:
        raise ValueError('时间戳超出共享核心的 ID 范围')
    result = timestamp * 1000000000 + pool * 100000 + draw_number
    if result > 9223372036854775807:
        raise ValueError('逐抽 ID 超出 int64 范围')
    return result


def validate_pages(pages):
    records_by_identity = {}
    query_by_identity = {}
    groups = collections.defaultdict(list)
    for page in pages:
        query = decimal(page['queryGachaType'], '查询类型')
        if query not in QUERY_TYPES:
            raise ValueError('响应包含未声明的查询类型')
        total = decimal(page['totalCount'], '服务器总抽数', 50000)
        cursor = decimal(page['nextCursor'], '分页游标', 9223372036854775807)
        more = page['hasMore']
        if not isinstance(more, bool):
            raise ValueError('hasMore 必须是布尔值')
        operation_list = page['records']
        if not isinstance(operation_list, list) or more and not operation_list:
            raise ValueError('分页响应的操作数组无效')
        previous = None
        page_draw_count = 0
        for operation in operation_list:
            record_id = decimal(operation['recordId'], '原始操作 ID', 9223372036854775807)
            pool_id = decimal(operation['poolId'], '原始卡池 ID', 2147483647)
            second = decimal(operation['gachaTime'], '抽取时间戳')
            if record_id <= 0 or pool_id <= 0 or second <= 0:
                raise ValueError('原始操作的 ID、卡池或时间为空')
            if previous is not None and record_id >= previous:
                raise ValueError('响应中的原始操作 ID 没有严格降序排列')
            previous = record_id
            rewards = operation['rewards']
            if not isinstance(rewards, list) or len(rewards) not in (1, 10):
                raise ValueError('出现未核实的观测操作长度')
            page_draw_count += len(rewards)
            for reward in rewards:
                item = decimal(reward['itemId'], '物品 ID', 2147483647)
                if item <= 0:
                    raise ValueError('物品 ID 必须为正整数')
                decimal(reward['itemType'], '物品类型')
                decimal(reward['itemNum'], '原始物品数量')
            identity = (pool_id, str(record_id))
            if identity in records_by_identity and records_by_identity[identity] != operation:
                raise ValueError('同一原始操作出现冲突内容')
            if identity in query_by_identity and query_by_identity[identity] != query:
                raise ValueError('同一原始操作被归入不同观测类别')
            records_by_identity[identity] = operation
            query_by_identity[identity] = query
        if total < page_draw_count:
            raise ValueError('响应内逐抽数超过服务器声明的总抽数')
        if more and cursor != previous:
            raise ValueError('继续分页游标与本批最后一笔操作不一致')
        if not more and cursor != 0:
            raise ValueError('末批响应的游标不是零')
        groups[query].append(page)
    if set(groups) != set(QUERY_TYPES):
        missing = sorted(set(QUERY_TYPES) - set(groups))
        raise ValueError('尚未采到全部查询类型：' + ', '.join(map(str, missing)))
    counts = {}
    for query in QUERY_TYPES:
        group = groups[query]
        totals = {decimal(page['totalCount'], '服务器总抽数') for page in group}
        if len(totals) != 1:
            raise ValueError('采集期间总抽数改变；请在没有新增观测时重新采集')
        total, = totals
        ordered = sorted(group, key=lambda page: int(page['records'][0]['recordId']) if page['records'] else -1, reverse=True)
        terminal = [page for page in group if not page['hasMore']]
        if len(terminal) != 1 or ordered[-1] is not terminal[0]:
            raise ValueError('查询类型 {} 的末批响应不唯一或位置不符'.format(query))
        for previous, current in zip(ordered, ordered[1:]):
            if not previous['hasMore'] or not current['records']:
                raise ValueError('查询类型 {} 的响应链中断'.format(query))
            if int(current['records'][0]['recordId']) >= int(previous['nextCursor']):
                raise ValueError('查询类型 {} 的分页范围重叠'.format(query))
        count = sum(len(operation['rewards']) for identity, operation in records_by_identity.items()
                    if query_by_identity[identity] == query)
        if count != total:
            raise ValueError('查询类型 {} 未完整：已保存 {} 抽，服务器声明 {} 抽'.format(query, count, total))
        counts[str(query)] = count
    expanded = []
    for identity in sorted(records_by_identity, key=lambda identity: (query_by_identity[identity], int(records_by_identity[identity]['gachaTime']), int(identity[1]))):
        operation = records_by_identity[identity]
        query = query_by_identity[identity]
        for index, reward in enumerate(operation['rewards']):
            expanded.append({'queryGachaType': query,
                             'poolId': int(operation['poolId']), 'sourceRecordId': str(operation['recordId']),
                             'rewardIndex': index,
                             'gachaTime': str(operation['gachaTime']), 'itemId': int(reward['itemId']),
                             'itemType': int(reward['itemType'])})
    return {'counts': counts, 'records': expanded}


def make_uigf(records, mapping, uid):
    if not isinstance(uid, str) or len(uid) > 50 or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in uid):
        raise ValueError('UID 必须是不含控制字符且至多 50 字符的字符串')
    uid.encode('utf-8', 'strict')
    if len(records) > 50000:
        raise ValueError('抽取数量超过项目单次文件导入的 50000 条范围')
    items, operations_by_second = [], {}
    missing = set()
    ordered = sorted(records, key=lambda row: (int(row['gachaTime']), int(row['queryGachaType']), int(row['sourceRecordId']), row['rewardIndex']))
    for row in ordered:
        pool = str(decimal(row['queryGachaType'], '查询类型'))
        if int(pool) not in QUERY_TYPES:
            raise ValueError('不支持的观测类别')
        second = decimal(row['gachaTime'], '抽取时间戳')
        position = decimal(row['rewardIndex'], '原数组位置', 9)
        source_id = str(decimal(row['sourceRecordId'], '原始操作 ID', 9223372036854775807))
        time_key = (pool, second)
        previous_source_id, next_position = operations_by_second.get(time_key, (source_id, 0))
        if previous_source_id != source_id:
            raise ValueError('同池同秒存在多笔操作；当前核实的 ID 槽位方案无法无歧义导出')
        if position != next_position:
            raise ValueError('同池同秒的抽取位置必须从 0 开始连续排列，不能缺号或重号')
        operations_by_second[time_key] = (source_id, position + 1)
        record_id = generate_unique_id(second, pool, position)
        resource_id = decimal(row['itemId'], '物品 ID', 2147483647)
        key = '{}:{}'.format(row['itemType'], resource_id)
        entry = mapping.get(key)
        if entry is None:
            missing.add(key)
            continue
        name, kind, rarity = entry['name'], entry['itemType'], entry['rarity']
        if not isinstance(name, str) or not name or len(name) > 255 or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in name):
            raise ValueError('物品映射中的名称无效：' + key)
        if kind not in ('角色', '灵子') or rarity not in (3, 4, 5):
            raise ValueError('观测物品的类型或稀有度没有完整核实：' + key)
        moment = datetime.fromtimestamp(second, tz=BEIJING)
        if moment < datetime(2020, 9, 1, tzinfo=timezone.utc) or second > int(time.time()) + 86400:
            raise ValueError('抽取时间不在项目接受的范围内')
        items.append({'count': '1', 'gacha_type': pool, 'uigf_gacha_type': pool,
                      'id': str(record_id), 'item_id': str(resource_id), 'item_type': kind,
                      'name': name, 'rank_type': str(rarity),
                      'time': moment.strftime('%Y-%m-%d %H:%M:%S')})
    if missing:
        raise ValueError('未取得物品名称或星级映射：' + ', '.join(sorted(missing)))
    if any(count not in (1, 10) for _, count in operations_by_second.values()):
        raise ValueError('观测操作不完整；单抽必须包含位置 0，十连必须包含位置 0..9')
    return {'info': {'export_app': APP_NAME, 'export_app_version': APP_VERSION,
                     'export_timestamp': int(time.time()), 'version': 'v4.2'},
            GAME_KEY: [{'uid': uid, 'lang': 'zh-cn', 'timezone': 8, 'list': items}]}


def owner_home():
    uid = os.getuid()
    if os.geteuid() == 0:
        uid = int(os.environ.get('SUDO_UID', '-1'))
        if uid <= 0:
            raise RuntimeError('请从普通用户终端使用 sudo 运行')
    return Path(pwd.getpwuid(uid).pw_dir)


def drop_privileges():
    if os.geteuid() != 0:
        return
    uid = int(os.environ.get('SUDO_UID', '-1'))
    gid = int(os.environ.get('SUDO_GID', '-1'))
    if uid <= 0 or gid < 0 or uid != Path(__file__).stat().st_uid:
        raise RuntimeError('只允许脚本所属用户通过 sudo 取得读端口')
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


@contextlib.contextmanager
def live_game():
    if sys.platform != 'darwin':
        raise RuntimeError('此脚本使用 macOS 的只读端口和系统加密库，需要 macOS')
    home = owner_home()
    processes = subprocess.run(['/usr/bin/pgrep', '-x', 'AzurPromilia'],
                               capture_output=True, text=True, check=False).stdout.split()
    if len(processes) != 1:
        raise RuntimeError('需要且只允许一个正在运行的蓝色星原进程')
    pid = int(processes[0])
    executable = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'comm='],
                                capture_output=True, text=True, check=True).stdout.strip()
    if executable != str(home) + EXPECTED_EXECUTABLE_SUFFIX:
        raise RuntimeError('游戏进程不属于已核实的 PlayCover 安装路径')
    with TaskRead(pid) as task:
        before = task.signature_status()
        if before & 0x10000000:
            raise RuntimeError('游戏已有调试标记，未开始采集')
        drop_privileges()
        images = [image for image in task.dyld_images() if Path(image['path']).name == 'UnityFramework']
        if len(images) != 1:
            raise LayoutError('游戏中未找到唯一 UnityFramework')
        base = images[0]['base']
        if image_uuid(task, base) != EXPECTED_UUID:
            raise LayoutError('客户端 UUID 已改变；为避免错误读取，当前脚本已停止')
        notice('已取得只读端口并放弃管理员身份', CYAN)
        try:
            yield task, base
        finally:
            after = task.signature_status()
            if before != after or after & 0x10000000:
                raise RuntimeError('游戏签名或调试标记发生变化，采集已停止')


class CaptureStore:
    def __init__(self):
        self.pages = {}
        self.records = {}
        self.draw_count = 0

    def add(self, page):
        digest = hashlib.sha256(canonical(page)).digest()
        if digest in self.pages:
            return False
        draws = 0
        for record in page['records']:
            identity = (record['poolId'], record['recordId'])
            draws += len(record['rewards'])
            if identity not in self.records:
                self.records[identity] = record
                self.draw_count += len(record['rewards'])
            elif self.records[identity] != record:
                raise ValueError('同一原始操作的内容发生变化，已停止采集')
        self.pages[digest] = page
        name = QUERY_NAMES[page['queryGachaType']]
        status = '检测到卡池还可翻页' if page['hasMore'] else '已到卡池末页'
        notice(f'发现数据：{name} 卡池 {draws} 条抽卡数据，累计 {self.draw_count} 抽，{status}', CYAN)
        return True


class ResponseTracker:
    def __init__(self, pool_types):
        self.pool_types = pool_types
        self.primed = False
        self.baseline = None
        self.candidate = None
        self.accepted_marker = None
        self.accepted_query = None
        self.startup_cache_detected = False

    def observe(self, sample):
        if sample is None:
            self.primed = True
            self.candidate = None
            return None
        page = sample['page']
        payload = {key: value for key, value in page.items() if key != 'queryGachaType'}
        marker = sample['response_address'], hashlib.sha256(canonical(payload)).hexdigest()
        if not self.primed:
            self.primed = True
            self.baseline = marker
            self.startup_cache_detected = True
            return None
        if self.baseline == marker:
            return None
        self.baseline = None
        query = page['queryGachaType']
        actual_queries = set()
        for operation in page['records']:
            actual = self.pool_types.get(str(operation['poolId']))
            if actual is None:
                raise ValueError('响应包含本机卡池表尚未核实的 poolId：' + str(operation['poolId']))
            actual_queries.add(actual)
        if len(actual_queries) > 1:
            raise ValueError('同一响应混合了不同类别的卡池')
        if actual_queries and actual_queries != {query}:
            self.candidate = None
            return None
        if self.accepted_marker == marker and self.accepted_query != query:
            self.candidate = None
            return None
        candidate = marker, query
        if self.candidate != candidate:
            self.candidate = candidate
            return None
        self.accepted_marker, self.accepted_query = marker, query
        return page


def collect_history(task, base, timeout, pool_types):
    reader = HistoryReader(task, base, LAYOUT)
    store = CaptureStore()
    tracker = ResponseTracker(pool_types)
    signature_flags = task.signature_status()
    start = time.monotonic()
    announced, cache_notice = False, False
    try:
        while time.monotonic() - start < timeout:
            if task.signature_status() != signature_flags:
                raise RuntimeError('游戏签名标记发生变化，已停止只读采集')
            try:
                capture = reader.capture()
                if not announced:
                    notice('请进入抽卡数据界面，依次查看每个卡池的抽卡数据，并翻到卡池末页', YELLOW)
                    announced = True
                page = tracker.observe(capture)
                if tracker.startup_cache_detected and not cache_notice:
                    notice('启动时已有缓存响应；请重新进入记录界面触发新响应，从第一页开始查看', YELLOW)
                    cache_notice = True
                if page and page['queryGachaType'] in QUERY_TYPES and store.add(page):
                    try:
                        return validate_pages(store.pages.values())
                    except ValueError:
                        pass
            except (Unavailable, UnstableSnapshot):
                tracker.candidate = None
            time.sleep(0.08)
    except KeyboardInterrupt:
        notice('已停止采集，正在核对已采集的数据', YELLOW)
    return validate_pages(store.pages.values())


def publish_export(capture, mapping, uid):
    for row in capture['records']:
        if mapping['poolTypes'].get(str(row['poolId'])) != row['queryGachaType']:
            raise ValueError('原始 poolId 与查询类别不符：' + str(row['poolId']))
    document = make_uigf(capture['records'], mapping['items'], uid=uid)
    account = document[GAME_KEY][0]
    counts = {str(query): sum(row['gacha_type'] == str(query) for row in account['list']) for query in QUERY_TYPES}
    if counts != capture['counts'] or len({row['id'] for row in account['list']}) != len(capture['records']):
        raise ValueError('UIGF 逐抽数量或 ID 核对失败')
    return save_uigf(document)


def main():
    parser = argparse.ArgumentParser(
        description='采集蓝色星原 PlayCover 抽卡记录，在脚本同目录生成 UIGF v4.2 JSON 文件',
        epilog='采集期间请勿切换账号或新增观测')
    parser.add_argument('--uid', default='', help='可选：手动填写游戏 UID；默认留空')
    parser.add_argument('--app', type=Path, metavar='APP', help='游戏 .app 目录，默认使用当前用户的 PlayCover 安装')
    parser.add_argument('--timeout', type=float, default=900, metavar='SECONDS', help='采集最长等待秒数，默认 900')
    args = parser.parse_args()
    if not 1 <= args.timeout <= 86400:
        parser.error('--timeout 必须在 1 到 86400 秒之间')
    try:
        os.umask(0o077)
        if sys.platform != 'darwin':
            raise RuntimeError('自动读取本机游戏资源使用 macOS 系统加密库，需要 macOS')
        home = owner_home()
        app = args.app.expanduser().absolute() if args.app else home / 'Applications/PlayCover/蓝色星原：旅谣.app'
        with live_game() as (task, base):
            mapping = load_local_mapping(app, home)
            capture = collect_history(task, base, args.timeout, mapping['poolTypes'])
        notice('开始生成 UIGF 格式 JSON 文件', GREEN)
        path = publish_export(capture, mapping, args.uid)
        notice('导出结果：', GREEN)
        for query in QUERY_TYPES:
            print('{}：{} 抽'.format(QUERY_NAMES[query], capture['counts'][str(query)]))
        notice('导入文件：' + str(path), GREEN)
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, struct.error) as error:
        notice('已停止：' + str(error), RED, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        notice('已中断', YELLOW, file=sys.stderr)
        return 130


if __name__ == '__main__':
    raise SystemExit(main())

