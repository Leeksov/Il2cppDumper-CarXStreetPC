# CarX Street — Il2Cpp Reverse Engineering Guide

> **Игра:** CarX Street (Unity, IL2CPP scripting backend)  
> **Платформа:** Windows x64  
> **Unity:** 6000.0.58f2  
> **Metadata версия:** 31  
> **Il2Cpp версия:** 31  
> **Статус:** ✅ Полный дамп без ошибок + DummyDll (167 сборок)

---

## Оглавление

1. [Структура файлов игры](#1-структура-файлов-игры)
2. [Проблема — нестандартный global-metadata.dat](#2-проблема--нестандартный-global-metadatadat)
3. [Архитектура шифрования TOC](#3-архитектура-шифрования-toc)
4. [Алгоритм расшифровки шаг за шагом](#4-алгоритм-расшифровки-шаг-за-шагом)
5. [Маппинг секций TOC → стандартный заголовок](#5-маппинг-секций-toc--стандартный-заголовок)
6. [Нестандартные размеры структур](#6-нестандартные-размеры-структур)
7. [Как читать TOC через IDA Pro](#7-как-читать-toc-через-ida-pro)
8. [Ошибки и их исправление — хронология](#8-ошибки-и-их-исправление--хронология)
9. [Быстрый старт — воспроизвести весь процесс](#9-быстрый-старт--воспроизвести-весь-процесс)
10. [Адреса в GameAssembly.dll](#10-адреса-в-gameassemblydll)
11. [Справочник структур (v31)](#11-справочник-структур-v31)
12. [Диагностика новых обновлений игры](#12-диагностика-новых-обновлений-игры)

---

## 1. Структура файлов игры

```
CarX Street\
├── GameAssembly.dll            ← Il2Cpp native binary (PE64, ~200 MB)
└── CarX Street_Data\
    └── il2cpp_data\
        └── Metadata\
            └── global-metadata.dat   ← Зашифрованный файл метаданных
```

Стандартный Il2CppDumper ожидает, что `global-metadata.dat` начинается с магического числа `0xFAB11BAF`.  
В CarX Street файл начинается **иначе** — TOC зашифрован через XXTEA, строковые пулы закодированы XOR.

---

## 2. Проблема — нестандартный global-metadata.dat

### Что делает игра при загрузке метаданных

Функция `sub_180810040` в `GameAssembly.dll`:

1. **Читает байты `[4:636]`** файла как XXTEA-зашифрованный блок (158 DWORDs × 4 = 632 байта)
2. **Расшифровывает XXTEA** с ключом `"25afcedb240984a0"` (с нестандартным key schedule)
3. **Post-processing** на расшифрованном блоке:
   - `swap(dec[0], dec[627])`
   - `dec[9] ^= 0x27`
   - `dec[5] ^= 0x59`
4. Получает **TOC** (Table of Contents) — 157 DWORD-значений, каждое является смещением относительно `BASE = 484`
5. **XOR-декодирует две строковые секции:**
   - String pool (metadata names):   `byte[i] ^= (13 - i) & 0xFF`
   - StringLiteralData (строки кода): `byte[i] ^= (i + 95)  & 0xFF`
6. Все остальные секции хранятся **без дополнительного шифрования**

### Структура файла

```
Offset 0    : ??? (4 байта, не TOC)
Offset 4    : XXTEA-зашифрованный TOC блок (632 байта = 158 DWORDs)
Offset 636  : padding/прочее
Offset 484  : BASE — здесь начинаются все секции данных
              TOC[i] = offset_of_section_i = file_address - 484
```

---

## 3. Архитектура шифрования TOC

### XXTEA (нестандартный key schedule)

Стандартный XXTEA использует ключ как 4 × uint32. Игра использует **нестандартную перестановку байт**:

```python
key_bytes = bytearray('25afcedb240984a0', 'ascii')
k = [
    key_bytes[0] | (key_bytes[1] << 8) | (key_bytes[2] << 16) | (key_bytes[6] << 24),  # ← [6], не [3]!
    key_bytes[4] | (key_bytes[5] << 8) | (key_bytes[6] << 16) | (key_bytes[7] << 24),
    key_bytes[8] | (key_bytes[9] << 8) | (key_bytes[10] << 16) | (key_bytes[11] << 24),
    key_bytes[12] | (key_bytes[13] << 8) | (key_bytes[14] << 16) | (key_bytes[15] << 24),
]
```

Обратите внимание: `k[0]` использует `key_bytes[6]` вместо `key_bytes[3]` — это отличие от стандарта.

### Начальное значение `s` для расшифровки XXTEA

```python
n = 158  # количество DWORDs
s = (-1253254570 - 1640531527 * (52 // n)) & 0xFFFFFFFF
# Стандартный XXTEA: s = (6 + 52//n) * DELTA, где DELTA = 0x9E3779B9
# Здесь: -1253254570 = -(rounds * DELTA), что соответствует обратному ходу
```

### Post-processing (функция sub_180810040)

После XXTEA расшифровки выполняются три операции:

```python
dec[0], dec[627] = dec[627], dec[0]   # своп первого и последнего байта
dec[9] ^= 0x27                         # XOR байта 9
dec[5] ^= 0x59                         # XOR байта 5
```

### Валидация расшифровки

Последний DWORD расшифрованного блока (`dec[628:632]`) должен быть в диапазоне **625–628** (фактическая длина TOC в байтах).  
Если это не так — ключ или алгоритм неверный.

---

## 4. Алгоритм расшифровки шаг за шагом

```python
import struct

BASE = 484  # всё начинается с offset 484 в исходном файле

def decrypt_toc(raw_file):
    MASK = 0xFFFFFFFF
    key_bytes = bytearray('25afcedb240984a0', 'ascii')
    k = [
        key_bytes[0] | (key_bytes[1] << 8) | (key_bytes[2] << 16) | (key_bytes[6] << 24),
        key_bytes[4] | (key_bytes[5] << 8) | (key_bytes[6] << 16) | (key_bytes[7] << 24),
        key_bytes[8] | (key_bytes[9] << 8) | (key_bytes[10] << 16) | (key_bytes[11] << 24),
        key_bytes[12] | (key_bytes[13] << 8) | (key_bytes[14] << 16) | (key_bytes[15] << 24),
    ]
    enc = raw_file[4:636]
    v = [struct.unpack('<I', enc[i:i+4])[0] for i in range(0, 632, 4)]
    n = len(v)  # = 158
    s = (-1253254570 - 1640531527 * (52 // n)) & MASK
    y = v[0]
    while s:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - (((y ^ s) + (k[p & 3 ^ e] ^ z)) ^ ((4 * y ^ (z >> 5)) + ((y >> 3) ^ (16 * z))))) & MASK
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - (((y ^ s) + (k[0 ^ e] ^ z)) ^ ((4 * y ^ (z >> 5)) + ((y >> 3) ^ (16 * z))))) & MASK
        y = v[0]
        s = (s + 1640531527) & MASK  # следующий раунд

    dec = bytearray(b''.join(struct.pack('<I', x) for x in v))
    # Post-processing
    dec[0], dec[627] = dec[627], dec[0]
    dec[9] ^= 0x27
    dec[5] ^= 0x59
    return dec  # 632 байта = 158 DWORDs = TOC

# Чтение секции: TOC[byte_off] -> смещение от BASE
def toc_val(toc, byte_offset):
    return struct.unpack_from('<I', toc, byte_offset)[0]

# Файловый адрес секции:
# file_address = toc_val(toc, byte_offset) + BASE
```

### XOR декодирование строковых пулов

```python
# Строки метаданных (nameIndex → строки типов, методов и т.д.)
str_body_off = toc_val(toc, 432)          # смещение от BASE
str_size     = toc_val(toc, 304)          # 876 700 байт
for i in range(str_size):
    body[str_body_off + i] ^= (13 - i) & 0xFF

# Строковые литералы (значения строк в коде)
sld_body_off = toc_val(toc, 0)            # смещение от BASE
sld_size     = toc_val(toc, 508)          # 3 757 784 байт
for i in range(sld_size):
    body[sld_body_off + i] ^= (i + 95) & 0xFF
```

---

## 5. Маппинг секций TOC → стандартный заголовок

Это **главная таблица** — результат многих часов анализа в IDA Pro.  
Каждая строка: `(Секция, TOC_byte_offset, Размер, Stride_байт, Источник подтверждения)`

| Секция | TOC byte off | Размер | Stride | Подтверждение |
|--------|:---:|---:|:---:|---|
| `stringLiteral` | 524 | `TOC[40]` | 8 | прямое чтение |
| `stringLiteralData` | 432 | `TOC[304]` = 876 700 | 1 | XOR Region A |
| `string` | 0 | `TOC[508]` = 3 757 784 | 1 | XOR Region B |
| **`events`** | **492** | **67 104** (2796×24) | **24** | токены 0x14000001+ |
| `properties` | 468 | `TOC[88]` = 625 660 | 20 | `sub_18080F9A0` |
| `methods` | 144 | `TOC[536]` | 36 | прямое чтение |
| `parameters` | 360 | `TOC[320]` | 12 | прямое чтение |
| `fields` | 308 | 1 546 776 (`TOC[20]-TOC[308]`) | 12 | `sub_18080F8B0` |
| `genericParameters` | 20 | авто | 16 | `sub_18080EBF0` |
| `genericParameterConstraints` | 168 | 14 384 (3596×4) | 4 | `sub_18080EBA0` |
| `genericContainers` | 68 | 84 800 (5300×16) | 16 | `TOC[460]-TOC[68]` |
| `nestedTypes` | 460 | 42 980 (10745×4) | 4 | `sub_18080F510/F550` |
| `interfaces` | 484 | 61 552 (15388×4) | 4 | `sub_18080ECC0` |
| `vtableMethods` | 28 | авто | 8 | прямое чтение |
| `interfaceOffsets` | 248 | 90 084 (7507×12) | 12 | `sub_18080E810` |
| `typeDefinitions` | 156 | `TOC[384]` | 88 | прямое чтение |
| `images` | 96 | `TOC[396]` | 40 | прямое чтение |
| `assemblies` | 596 | 10 688 (167×64) | 64 | прямое чтение |
| `exportedTypeDefinitions` | 76 | авто | 4 | прямое чтение |

> **Примечание по строковому пулу:**  
> Строковый пул — это **два смежных региона**, оба начинаются с `TOC[432]`:  
> - Region A (876 700 B): данные строковых литералов (`stringLiteralData`)  
> - Region B (3 757 784 B): null-terminated имена метаданных (`string`)  
> `stringOffset` в заголовке = Region A base, потому что `nameIndex` — это смещение от начала Region A.

### Зачем нужен VERSION=31, а не 29?

В `Il2CppMethodDefinition` для версии 31 добавлено поле `returnParameterToken` (+4 байта):

```
v27: methodIndex(4) + invoker_index(4) + token(4) + flags(2) + iflags(2) + slot(2) + parameterCount(2) = 20 байт
v31: + returnType(4) + parameterStart(4) + genericContainerIndex(4) + returnParameterToken(4) + ... = 36 байт
```

Использование VERSION=29 → неправильный stride (32 байта) → все offsets сдвигаются → OOB при чтении returnType.

---

## 6. Нестандартные размеры структур

Это **критически важно** — Il2CppDumper по умолчанию знает "стандартные" размеры.  
Игра имеет **нестандартные** struct sizes:

| Структура | Ожидаемый (v29) | Фактический | Разница |
|-----------|:---:|:---:|---|
| `Il2CppTypeDefinition` | 80 байт | **88 байт** | +8: два дополнительных поля |
| `Il2CppMethodDefinition` | 32 байт | **36 байт** | +4: `returnParameterToken` |
| `Il2CppFieldDefinition` | 12 байт | 12 байт | стандарт |
| `Il2CppParameterDef` | 12 байт | **16 байт** | +4 |
| `Il2CppPropertyDefinition` | 12 байт | **20 байт** | +8: нативный 5-польный формат |
| `Il2CppEventDefinition` | 20 байт | 24 байт | +4: token field (v19+) |
| `Il2CppGenericContainer` | 12 байт | **16 байт** | +4 |
| `Il2CppGenericParameter` | 16 байт | **16 байт** | `constraintsStart` и `constraintsCount` = **short** (2 байта каждый!) |
| `Il2CppImageDefinition` | 32 байт | **40 байт** | +8 |
| `Il2CppAssemblyDefinition` | 64 байт | 64 байт | стандарт |
| `Il2CppInterfaceOffsetPair` | 8 байт | **12 байт** | +4 |

### Il2CppGenericParameter — важная ловушка!

```csharp
// В MetadataClass.cs:
public class Il2CppGenericParameter {
    public int ownerIndex;           // +0
    public int nameIndex;            // +4
    public short constraintsStart;   // +8  ← SHORT, не int!
    public short constraintsCount;   // +10 ← SHORT, не int!
    public short num;                // +12
    public short flags;              // +14
}  // итого: 16 байт
```

Если читать `constraintsStart` как int32 — получаем мусор при доступе к `genericParameterConstraints`.

### Il2CppTypeDefinition — полный layout (88 байт)

```
+0   nameIndex              (int, 4)
+4   namespaceIndex         (int, 4)
+8   byvalTypeIndex         (int, 4)
+12  declaringTypeIndex     (int, 4)
+16  parentIndex            (int, 4)
+20  elementTypeIndex       (int, 4)
+24  genericContainerIndex  (int, 4)
+28  flags                  (uint, 4)
+32  fieldStart             (int, 4)
+36  methodStart            (int, 4)
+40  eventStart             (int, 4)   ← accessor: sub_18080F?? через TOC[492]
+44  propertyStart          (int, 4)   ← accessor: sub_18080F9A0 через TOC[468]
+48  nestedTypesStart       (int, 4)   ← accessor: sub_18080F510 через TOC[460]
+52  vtableStart            (int, 4)
+56  interfacesStart        (int, 4)   ← accessor: sub_18080ECC0 через TOC[484]
+60  interfaceOffsetsStart  (int, 4)   ← accessor: sub_18080E810 через TOC[248]
+64  methodCount            (short, 2)
+66  propertyCount          (short, 2)
+68  fieldCount             (short, 2)
+70  eventCount             (short, 2)
+72  nestedTypeCount        (short, 2)
+74  vtableCount            (short, 2)
+76  interfacesCount        (short, 2)
+78  interfaceOffsetsCount  (short, 2)
+80  bitfield               (uint, 4)
+84  bitfield2              (uint, 4)
= 88 байт (нет token поля — отличие от некоторых builds)
```

---

## 7. Как читать TOC через IDA Pro

### Паттерн доступа к секции в game-коде

Все accessor-функции следуют одному шаблону:

```c
// Общий паттерн:
section_base = qword_1875109A8           // base адрес данных в памяти
             + *(int *)(qword_187510A10 + TOC_BYTE_OFFSET)  // смещение секции из TOC
             + 484;                       // BASE константа

// Элемент i:
element_ptr = section_base + stride * (start_index + i);
```

### Как найти accessor-функцию для секции X

1. Определите offset поля `xStart` в `Il2CppTypeDefinition`
   - eventStart = +40, propertyStart = +44, nestedTypesStart = +48 и т.д.

2. В IDA ищите функцию, которая:
   - Читает `[TypeDef_ptr + offset]` (например, `*(_DWORD *)(a2 + 40)` для eventStart)
   - Умножает на stride секции (24 для events, 20 для properties и т.д.)
   - Прибавляет `qword_1875109A8 + *(int *)(qword_187510A10 + X) + 484`

3. `X` в последнем выражении = **TOC byte offset** для данной секции

### Известные accessor-функции

| Функция | Секция | TOC byte off | Stride |
|---------|--------|:---:|:---:|
| `sub_18080F9A0` | properties | 468 | 20 |
| `sub_18080F8B0` | fields | 308 | 12 |
| `sub_18080F510` | nestedTypes (count) | 460 | 4 |
| `sub_18080F550` | nestedTypes (iterate) | 460 | 4 |
| `sub_18080ECC0` | interfaces | 484 | 4 |
| `sub_18080EBA0` | genericParameterConstraints | 168 | 4 |
| `sub_18080EBF0` | genericParameters | 20 | 16 |
| `sub_18080E810` | interfaceOffsets | 248 | 12 |
| `sub_18080F720` | genericContainers | 68 | 16 |

### Как найти правильный размер секции

Если IDA не даёт явного размера:

```python
# Метод 1: разница между двумя соседними TOC-значениями
size = TOC[next_section_byte_off] - TOC[this_section_byte_off]

# Метод 2: перебор всех TOC-значений, поиск пары (A, B) где B - A = нужный_размер
target_size = expected_count * stride
for boff, val in toc_entries:
    if val + target_size in toc_values:
        print(f"TOC[{boff}] is likely the section, size confirmed = {target_size}")

# Метод 3: проверка данных — токены Il2Cpp специфичны для каждой секции:
# events:     токены начинаются с 0x14000001
# methods:    токены начинаются с 0x06000001
# fields:     токены начинаются с 0x04000001
# properties: токены начинаются с 0x17000001
# types:      токены начинаются с 0x02000001
```

---

## 8. Ошибки и их исправление — хронология

### Ошибка 1: 6025 ошибок в dump.cs — `properties`

**Симптом:** `IndexOutOfRangeException` в `Il2CppDecompiler.cs:214` (`metadata.propertyDefs[i]`)

**Причина:** Секция `properties` маппилась на неправильный TOC-offset с неверным размером (8080 entries вместо 31283). Также stride был 12 байт вместо нативных 20.

**Диагностика через IDA:** `sub_18080F9A0` показал:
- `*(int *)(qword_187510A10 + 468)` = offset → TOC byte offset = **468**
- stride = **20** (умножение `24LL * propertyStart` — нет, 5 полей × 4 = 20)
- size из `*(int *)(qword_187510A10 + 88)` → TOC byte offset для size = **88**

**Исправление в `convert_metadata.py`:**
```python
('properties', 468, 88, 20),  # было: ('properties', 200, 328, 12)
```

### Ошибка 2: 86 ошибок — `fields`

**Симптом:** Ошибки для TypeDef индексов 32293+

**Причина:** `fields` секция содержала только 128515 entries, а требовалось 128898+. Функция `compute_section_size` находила "ближайший следующий" TOC-offset неправильно.

**Диагностика:** Из IDA (`sub_18080F8B0`) + анализ TOC:
```
размер = TOC[20] - TOC[308] = 19134344 - 17587568 = 1546776 байт = 128898 × 12
```

**Исправление:**
```python
('fields', 308, 1546776, 12),  # явный размер вместо авто-вычисления
```

### Ошибка 3: 45 ошибок — `genericContainers`

**Симптом:** `/* ERROR TypeDefIndex N: Index was outside the bounds of the array. */` внутри объявлений методов

**Причина:** Ошибка была не на строке 27 (dump.cs), а в `Il2CppDecompiler.cs:308`: `metadata.genericContainers[methodDef.genericContainerIndex]`. Индексы доходили до 5299, а секция содержала только 5013 entries.

**Диагностика:**
```
TOC[460] - TOC[68] = 19372472 - 19287672 = 84800 байт = 5300 entries × 16
```

**Исправление:**
```python
('genericContainers', 68, 84800, 16),  # явный размер
```

### Ошибка 4: DummyDll краш — `nestedTypes`

**Симптом:** `IndexOutOfRangeException` в `DummyAssemblyGenerator.cs:109` (`metadata.typeDefs[nestedIndex]`). Значения в `nestedTypeIndices` были отрицательными / огромными.

**Причина:** `nestedTypes` маппилась на `TOC[76]` (неверно). Настоящий offset — `TOC[460]`.

**Диагностика через IDA:** `sub_18080F510/F550` использует `*(int *)(qword_187510A10 + 460)`.  
Проверка: `TOC[460]` даёт ровно 10745 entries × 4 = 42980 байт.

**Сопутствующие исправления:**
- `interfaces`: `TOC[168]` → `TOC[484]` (61552 байт = 15388 × 4)
- `fieldRefs`: `TOC[168]` → `None` (не нужно для DummyDll)
- `exportedTypeDefinitions`: `TOC[76]`

### Ошибка 5: DummyDll краш — `genericParameterConstraints`

**Симптом:** Краш в `DummyAssemblyGenerator.cs:666`:  
`il2Cpp.types[metadata.constraintIndices[param.constraintsStart + i]]`

**Причина 1:** `constraintIndices` маппился на `TOC[472]` — неверно.  
**Причина 2 (критически важно):** `Il2CppGenericParameter.constraintsStart` и `constraintsCount` — **short** (2 байта), а читались как int. Поэтому значения были некорректными ещё до обращения к массиву.

**Диагностика через IDA:** `sub_18080EBA0` использует `*(int *)(qword_187510A10 + 168)`.  
Расчёт размера: из TypeDef данных → нужно 3596 entries → 3596 × 4 = **14384 байт**.

**Исправление:**
```python
('genericParameterConstraints', 168, 14384, 4),  # TOC[168], не TOC[472]
```

### Ошибка 6: DummyDll краш — `events`

**Симптом:** Краш в `DummyAssemblyGenerator.cs:362` (`metadata.eventDefs[i]`).  
Секция `events` имела `off=0, size=0`.

**Диагностика:**
1. Из TypeDef данных: 860 типов с событиями, max `eventStart + eventCount = 2796`
2. Нужно: **2796 × 24 = 67104 байт**
3. Перебор TOC: единственная пара `(TOC[492], TOC[?])` где разница = 67104
4. Проверка токенов: начинаются с `0x14000001, 0x14000002...` ✅

**Исправление:**
```python
('events', 492, 67104, 24),
```

---

## 9. Быстрый старт — воспроизвести весь процесс

### Шаг 1: Предварительные требования

```
- Python 3.8+
- .NET 6.0 SDK
- Il2CppDumper (модифицированная версия — см. ниже)
- IDA Pro (опционально, для диагностики)
```

### Шаг 2: Скопировать файлы игры

```
global-metadata.dat    ← из CarX Street_Data\il2cpp_data\Metadata\
GameAssembly.dll       ← из корня игры
```

### Шаг 3: Расшифровать метаданные

```bash
# Положить convert_metadata.py рядом с global-metadata.dat
python convert_metadata.py

# Результат: global-metadata-decrypted.dat
# Ожидаемый вывод:
#   Validation OK (last DWORD = 627)
#   events: 4,865,872 / 67,104
#   properties: 31,283 entries × 20 bytes = 625,660 bytes
```

### Шаг 4: Собрать модифицированный Il2CppDumper

```bash
cd Il2CppDumper\Il2CppDumper
dotnet build -c Release --framework net6.0
```

> **Почему нужна модификация?** Стандартный Il2CppDumper не знает о 88-байтных `Il2CppTypeDefinition` и 36-байтных `Il2CppMethodDefinition`. Нужен форк с поддержкой этих размеров.

### Шаг 5: Запустить дамп

```bash
dotnet run --project Il2CppDumper\Il2CppDumper --framework net6.0 -- \
    GameAssembly.dll \
    global-metadata-decrypted.dat \
    dump_output
```

### Ожидаемый результат

```
Initializing metadata...
Metadata Version: 31
Initializing il2cpp file...
Il2Cpp Version: 31
Searching...
CodeRegistration : 185872fd0
MetadataRegistration : 18692a6f0
Dumping...
Done!
Generate struct...
WARNING: Struct generation failed (non-fatal): ...   ← это нормально
Generate dummy dll...
Done!
```

**Выходные файлы:**
```
dump_output\
├── dump.cs                  ← 1 611 863 строк, 0 ошибок
├── dump_output\DummyDll\
│   ├── Assembly-CSharp.dll  ← 8.2 MB (основная сборка игры)
│   ├── mscorlib.dll
│   ├── UnityEngine.*.dll
│   └── ... (167 DLL файлов итого)
├── script.py                ← для IDA
└── ghidra.py
```

---

## 10. Адреса в GameAssembly.dll

> Актуально для версии, с которой велась работа (Unity 6000.0.58f2)

| Символ | Адрес |
|--------|-------|
| `CodeRegistration` | `0x185872FD0` |
| `MetadataRegistration` | `0x18692A6F0` |
| `g_MetadataRegistration.typesCount` | `0x18692A718` (offset +48 от base) |
| `g_MetadataRegistration.typesCount value` | `101 396` |
| TOC decryption function | `sub_180810040` |
| properties accessor | `sub_18080F9A0` |
| fields accessor | `sub_18080F8B0` |
| nestedTypes accessor | `sub_18080F510` / `sub_18080F550` |
| interfaces accessor | `sub_18080ECC0` |
| interfaceOffsets accessor | `sub_18080E810` |
| genericParameters accessor | `sub_18080EBF0` |
| genericParameterConstraints accessor | `sub_18080EBA0` |
| genericContainers accessor | `sub_18080F720` |

### Глобальные переменные рантайма

```
qword_1875109A8   ← base адрес всех данных метаданных в памяти
qword_187510A10   ← указатель на расшифрованный TOC (in-memory)
qword_187510A08   ← CodeRegistration pointer
```

---

## 11. Справочник структур (v31)

### Il2CppGlobalMetadataHeader (стандартный, после конвертации)

```c
struct Il2CppGlobalMetadataHeader {
    uint32_t sanity;                // 0xFAB11BAF
    int32_t  version;               // 31
    // 31 пар (offset, size):
    uint32_t stringLiteralOffset;   uint32_t stringLiteralCount;
    uint32_t stringLiteralDataOffset; uint32_t stringLiteralDataSize;
    uint32_t stringOffset;          uint32_t stringSize;
    uint32_t eventsOffset;          uint32_t eventsCount;      // Il2CppEventDefinition
    uint32_t propertiesOffset;      uint32_t propertiesCount;  // Il2CppPropertyDefinition
    uint32_t methodsOffset;         uint32_t methodsCount;     // Il2CppMethodDefinition
    // ... (см. MetadataClass.cs для полного списка)
    uint32_t typeDefinitionsOffset; uint32_t typeDefinitionsCount;
    // ...
};
```

### Il2CppPropertyDefinition (нативный 20-байтный формат)

```c
struct Il2CppPropertyDefinition {
    uint32_t nameIndex;   // индекс в string pool
    int32_t  get;         // локальный индекс метода get (относительно typeDefinition.methodStart)
    int32_t  set;         // локальный индекс метода set
    uint32_t attrs;       // PropertyAttributes
    uint32_t token;       // 0x17xxxxxx
};  // 20 байт
```

### Il2CppEventDefinition (24 байта, v19+)

```c
struct Il2CppEventDefinition {
    uint32_t nameIndex;   // индекс в string pool
    int32_t  typeIndex;   // индекс в types table
    int32_t  add;         // индекс метода add
    int32_t  remove;      // индекс метода remove
    int32_t  raise;       // индекс метода raise (-1 если нет)
    uint32_t token;       // 0x14xxxxxx
};  // 24 байта
```

---

## 12. Диагностика новых обновлений игры

При обновлении игры некоторые маппинги могут измениться. Вот чек-лист для быстрой диагностики:

### Шаг 1: Проверить валидацию TOC

```python
last_dword = struct.unpack_from('<I', toc, 628)[0]
# Должно быть 625-628. Если нет — ключ XXTEA изменился.
```

Если ключ изменился — ищите в IDA функцию загрузки метаданных (обычно вызывается из `il2cpp_set_config`), найдите строку-ключ и post-processing шаги.

### Шаг 2: Проверить размеры структур

```python
# Запустить дамп и посмотреть в dump.cs на первый класс:
# Если методы/поля/свойства идут "не туда" — stride изменился
# Проверить: sizeof(Il2CppTypeDefinition) через IDA
#   -> ищем функцию, которая делает: ptr += N при переборе TypeDef-ов
```

### Шаг 3: Найти изменившиеся TOC-offset'ы

Если после конвертации появляются ошибки типа `IndexOutOfRangeException`:

1. Запустить дамп в **Debug** режиме для полного stack trace
2. Определить, какая секция вызывает OOB
3. В IDA найти соответствующий accessor (по паттерну `qword_1875109A8 + *(int *)(qword_187510A10 + X)`)
4. Обновить TOC byte offset в `convert_metadata.py`

### Шаг 4: Проверить размеры проблемных секций

```python
# Использовать данные TypeDef для вычисления нужного размера:
max_end = max(typedef.xStart + typedef.xCount for all typedefs)
needed_bytes = max_end * stride
print(f"Need {max_end} entries = {needed_bytes} bytes")
```

Затем в TOC найти запись, у которой разница до следующей записи = `needed_bytes`.

### Шаг 5: Верификация через токены

Il2Cpp токены имеют фиксированные high-byte значения — это лучший способ верификации:

| Секция | Токен prefix |
|--------|:---:|
| `typeDefinitions` | `0x02` |
| `fields` | `0x04` |
| `methods` | `0x06` |
| `properties` | `0x17` |
| `events` | `0x14` |
| `parameters` | `0x08` |

```python
# Проверка: прочитать первые N записей и посмотреть на token поле
# Для events (offset +20 из начала записи):
token = struct.unpack_from('<I', data, event_offset + 20)[0]
assert (token >> 24) == 0x14, f"Bad token {token:#010x}"
```

---

## Авторы

Анализ проведён методами:
- **IDA Pro** — деcompile accessor функций для определения TOC-маппинга
- **Python скриптинг** — верификация через данные TypeDef и токены
- **Il2CppDumper** — итеративное тестирование (0 ошибок в итоге)

---

*Последнее обновление: 2026-03-14*  
*Версия игры: CarX Street, Unity 6000.0.58f2, Il2Cpp v31*
