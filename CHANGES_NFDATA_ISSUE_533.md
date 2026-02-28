# Issue #533 – Require NFData for All Crypto Type Families

## Overview

This document explains the changes made to resolve GitHub Issue #533 in the `cardano-base` repository. The issue requested that `NFData` instances be added to the crypto type family data types across **VRF**, **KES**, and **DSIGN** implementations.

---

## Background: What is `NFData`?

`NFData` (from `Control.DeepSeq`) is a Haskell type class that enables **deep evaluation** of data structures — forcing every nested thunk to be fully evaluated to Normal Form. It is important in performance-sensitive and security-sensitive code (like cryptography) to:

- Prevent memory leaks from unevaluated thunk chains
- Enable safe benchmarking (e.g. with `criterion`)
- Allow force-evaluation of keys/signatures before storing or transmitting them

---

## Root Cause

The `VRFAlgorithm` type class (in `cardano-crypto-class`) already **requires** `NFData` for its three associated data types as superclass constraints:

```haskell
-- VRF/Class.hs (lines 89–91) — already present before our changes
class
  ( ...
  , NFData (CertVRF v)
  , NFData (VerKeyVRF v)
  , NFData (SignKeyVRF v)
  ) =>
  VRFAlgorithm v
```

Despite this requirement, several concrete implementations were **missing** the `NFData` instances. GHC needs these to be satisfied for any code that uses the `VRFAlgorithm` constraint. Similarly, stub/never-used implementations for KES and DSIGN were also missing them.

---

## Files Changed

### 1. `cardano-crypto-class/src/Cardano/Crypto/VRF/Mock.hs`

**Problem:** `MockVRF` is a mock VRF used in tests. Its three key/cert newtypes had no `NFData` instance even though `VRFAlgorithm` requires it.

**Fix:** Added `import Control.DeepSeq (NFData)` and appended `NFData` to the `deriving` clause of all three newtypes. Since they all wrap `Word64` (which already has `NFData`), this is safe to derive with `GeneralizedNewtypeDeriving`.

```diff
+import Control.DeepSeq (NFData)
 import Data.Proxy (Proxy (..))

   newtype VerKeyVRF MockVRF = VerKeyMockVRF Word64
-    deriving (Show, Eq, Ord, Generic, NoThunks)
+    deriving (Show, Eq, Ord, Generic, NoThunks, NFData)

   newtype SignKeyVRF MockVRF = SignKeyMockVRF Word64
-    deriving (Show, Eq, Ord, Generic, NoThunks)
+    deriving (Show, Eq, Ord, Generic, NoThunks, NFData)

   newtype CertVRF MockVRF = CertMockVRF Word64
-    deriving (Show, Eq, Ord, Generic, NoThunks)
+    deriving (Show, Eq, Ord, Generic, NoThunks, NFData)
```

---

### 2. `cardano-crypto-class/src/Cardano/Crypto/VRF/NeverUsed.hs`

**Problem:** `NeverVRF` is a placeholder implementation intended for contexts where VRF is never actually invoked. Its three data types (unit-like constructors) also lacked `NFData`.

**Fix:** Added `import Control.DeepSeq (NFData)` and derived `NFData` on all three types. These are simple unit-like data constructors, so `Generic`-based anyclass deriving works perfectly — `rnf` on a unit constructor is just `()`.

```diff
+import Control.DeepSeq (NFData)
 import GHC.Generics (Generic)

   data VerKeyVRF NeverVRF = NeverUsedVerKeyVRF
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   data SignKeyVRF NeverVRF = NeverUsedSignKeyVRF
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   data CertVRF NeverVRF = NeverUsedCertVRF
-    deriving (Show, Eq, Ord, Generic, NoThunks)
+    deriving (Show, Eq, Ord, Generic, NoThunks, NFData)
```

---

### 3. `cardano-crypto-class/src/Cardano/Crypto/KES/NeverUsed.hs`

**Problem:** `NeverKES` is a stub KES implementation (used when KES is not available). Its `VerKeyKES`, `SigKES`, `SignKeyKES`, and `UnsoundPureSignKeyKES` data types were all missing `NFData`.

**Fix:** Added `import Control.DeepSeq (NFData)` and derived `NFData` on all four types. All constructors are unit-like, making anyclass/generic derivation trivial.

```diff
+import Control.DeepSeq (NFData)
 import GHC.Generics (Generic)

   data VerKeyKES NeverKES = NeverUsedVerKeyKES
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   data SigKES NeverKES = NeverUsedSigKES
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   data SignKeyKES NeverKES = NeverUsedSignKeyKES
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   -- In UnsoundPureKESAlgorithm instance:
   data UnsoundPureSignKeyKES NeverKES = NeverUsedUnsoundPureSignKeyKES
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)
```

---

### 4. `cardano-crypto-class/src/Cardano/Crypto/KES/Mock.hs`

**Problem:** `MockKES` already had `NFData` on `VerKeyKES` (via `deriving newtype`), but `SigKES`, `SignKeyKES`, and `UnsoundPureSignKeyKES` were missing it.

- `SigKES (MockKES t)` contains a `Hash ShortHash ()` and a `SignKeyKES (MockKES t)` — both have `NFData`.
- `SignKeyKES (MockKES t)` contains a `VerKeyKES (MockKES t)` (already `NFData`) and a `Period` (`Word64`, already `NFData`).
- `UnsoundPureSignKeyKES` has the same structure as `SignKeyKES`.

**Fix:** Added `NFData` to the `deriving anyclass` clause on the three missing types. The recursive relationship (`SigKES` → `SignKeyKES` → `VerKeyKES`) is fully resolved because each type in the chain already has `NFData`.

```diff
   data SigKES (MockKES t) = SigMockKES !(Hash ShortHash ()) !(SignKeyKES (MockKES t))
     deriving stock (Show, Eq, Generic)
-    deriving anyclass (NoThunks)
+    deriving anyclass (NoThunks, NFData)

   data SignKeyKES (MockKES t) = SignKeyMockKES !(VerKeyKES (MockKES t)) !Period
     deriving stock (Show, Eq, Generic)
-    deriving anyclass (NoThunks)
+    deriving anyclass (NoThunks, NFData)

   data UnsoundPureSignKeyKES (MockKES t) = UnsoundPureSignKeyMockKES !(VerKeyKES (MockKES t)) !Period
     deriving stock (Show, Eq, Generic)
-    deriving anyclass (NoThunks)
+    deriving anyclass (NoThunks, NFData)
```

---

### 5. `cardano-crypto-class/src/Cardano/Crypto/DSIGN/NeverUsed.hs`

**Problem:** `NeverDSIGN` is a stub DSIGN that throws errors if actually used. Its `VerKeyDSIGN`, `SignKeyDSIGN`, and `SigDSIGN` were missing `NFData`.

**Fix:** Added `import Control.DeepSeq (NFData)` and derived `NFData` on all three unit-like data types.

```diff
+import Control.DeepSeq (NFData)
 import GHC.Generics (Generic)

   data VerKeyDSIGN NeverDSIGN = NeverUsedVerKeyDSIGN
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   data SignKeyDSIGN NeverDSIGN = NeverUsedSignKeyDSIGN
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)

   data SigDSIGN NeverDSIGN = NeverUsedSigDSIGN
-    deriving (Show, Eq, Generic, NoThunks)
+    deriving (Show, Eq, Generic, NoThunks, NFData)
```

---

## What Was NOT Changed (Already Correct)

| File | Status |
|------|--------|
| `VRF/Simple.hs` | ✅ Already had `NFData` on all three types |
| `VRF/Praos.hs` | ✅ Already had `NFData` via `deriving newtype` |
| `VRF/PraosBatchCompat.hs` | ✅ Already had `NFData` via `deriving newtype` |
| `DSIGN/Mock.hs` | ✅ Already had `NFData` on all three types |
| `KES/Single.hs`, `KES/CompactSingle.hs`, etc. | ✅ Already had conditional `NFData` instances |
| `VRF/Class.hs` | ✅ Already declared `NFData` as a superclass constraint |

---

## Derivation Strategy Used

Three Haskell derivation mechanisms were used, each appropriate to its context:

| Mechanism | When Used | Example |
|-----------|-----------|---------|
| `deriving newtype (NFData)` | Newtype wrapping a type with `NFData` | `VerKeyMockVRF Word64` |
| `deriving anyclass (NFData)` | Record/product types where all fields have `NFData` | `SigMockKES`, `SignKeyMockKES` |
| `deriving (NFData)` via `Generic` | Simple unit constructors and newtypes | `NeverUsedVerKeyKES` etc. |

**Note:** For unit-like constructors (e.g. `NeverUsedVerKeyVRF`), `rnf x = ()` — the `Generic`-derived `NFData` instance is effectively a no-op, which is exactly correct since there is nothing to evaluate.

---

## Verification

The library was built and the full test suite was run:

```
cabal build cardano-crypto-class   → Up to date ✅
cabal test cardano-crypto-class    → All tests passed ✅
```

Tests include thousands of QuickCheck property tests covering serialization, CBOR encoding/decoding, key verification, and `NoThunks` checks across all VRF, KES, DSIGN, and BLS12-381 implementations. All passed with no failures introduced by the changes.
