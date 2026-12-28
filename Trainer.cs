// KOF'98 UM FE (Steam, 64bit) NEOGEO mode training overlay - prototype 2
// Build: build.ps1  (uses the C# 5 compiler shipped with .NET Framework)
// All addresses are RVAs from the module base of KingOfFighters98UM_x64.exe (build 8170224).
//
// Input injection: the game's per-frame input routines read a raw pad byte with
//   movzx r8d, byte ptr [rip+disp]      (P1: RVA 0xD2FAB, P2: RVA 0xD1C52, both -> scratch global 0x779928)
// right after polling it, and derive "current / pressed / repeat" from it. We retarget that disp32 (in memory only)
// to a byte we own, so the game itself consumes our value exactly once per frame.
// The original displacement is restored when no override is needed and on exit.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

static class Addr {
    public const int P1 = 0x19EB280;          // player structs, 0x200 bytes each
    public const int P2 = 0x19EB480;
    public const int ObjPool = 0x19E1080;     // effect/projectile objects, 0x200 bytes each
    public const int ObjCount = 81;           // up to (but not including) P1
    public const int ObjSize = 0x200;
    public const int P1Input = 0x19F1E98;     // current input byte (U01 D02 L04 R08 A10 B20 C40 D80)
    public const int P2Input = 0x19F1EB0;
    public const int P2Raw = 0x19F3F36;       // the raw pad byte the P2 routine consumed this frame (it keeps it as "previous")
    public const int PadTemp = 0x779928;      // scratch global that receives the freshly polled pad byte
    public const int PadMerged = 0x5527EC;    // framework-side pad state, all pads merged (U01 D02 L04 R08 A10 B20 C80 D40)
    public const int P1ReadInstr = 0xD2FAB;   // 44 0F B6 05 disp32 : movzx r8d, byte ptr [PadTemp]
    public const int P2ReadInstr = 0xD1C52;
    public const int P2LoadInstr = 0xD1C40;   // 88 05 disp32 : mov [PadTemp], al  (2P's pad byte)
    public const int TestByte = 0x1AADF18;    // unused padding: 1P input during the self test
    public const int JunkByte = 0x1AADF10;    // unused padding: sink for a store we want to discard
    public const int P1PrevReadInstr = 0xD2FB3; // 0F B6 0D disp32 : movzx ecx, [P1Prev]
    public const int P1HeldStoreInstr = 0xD303E; // 44 88 0D disp32 : mov [P1Input], r9b
    public const int P1Prev = 0x19F0D4C;      // 1P pad byte of the previous frame
    public const int P2PadSource = 0x779934;  // scratch global holding 2P's freshly polled pad byte (the P2 routine loads it into PadTemp)
    public const int P1Capture = 0x19F3F2A;   // the P1 routine copies its "previous" byte here every frame
    public const int OverrideByte = 0x1AADF00; // unused zero padding at the end of .data: our injected input
    public const int ZeroByte = 0x1AADF08;     // stays 0: "no input"
    public const int FrameCounter = 0x19F3F5C; // 16bit, +1 per frame
    public const int Timer = 0x19F1128;        // round timer, BCD seconds
    public const int CameraX = 0x19F15C6;      // 16bit; follows the players by itself, 8px per frame
    public const int PosX = 0x18;              // in a player struct: 32bit fixed point, integer part in the high word
    // offsets inside an object
    public const int ScreenX = 0x24, PosY = 0x26, Facing = 0x38, Status = 0x7C;
    public const int Health = 0x138, HitsTaken = 0x1B0, PushBox = 0xA4;
    public const int Stocks = 0x1E3;           // power stocks (ADVANCED gauge); the gauge itself is the byte at 0xE9, full at 0x80
    public const byte MaxStocks = 3;
    public const int CharId = 0x70;           // character id, in character-select order (Kyo 0 ... Iori 0x1B ...)
    public const int StunState = 0x7E;        // 0 free, 1 guarding, 2 hitstun
    public const int BlockFlag = 0x179;       // 1 after a block for some characters only; not used for detection
    public const byte MaxHealth = 0x67;
}

static class Mem {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr written);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool VirtualProtectEx(IntPtr h, IntPtr addr, IntPtr size, uint prot, out uint oldProt);
    [DllImport("kernel32.dll")] static extern bool FlushInstructionCache(IntPtr h, IntPtr addr, IntPtr size);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);

    static IntPtr handle = IntPtr.Zero;
    static long baseAddr;
    public static Process Game;

    public static bool Attach() {
        foreach (Process p in Process.GetProcessesByName("KingOfFighters98UM_x64")) {
            // VM_READ | VM_WRITE | VM_OPERATION | QUERY_INFORMATION | SUSPEND_RESUME
            IntPtr h = OpenProcess(0x0C38, false, p.Id);
            if (h == IntPtr.Zero) continue;
            handle = h; Game = p; baseAddr = p.MainModule.BaseAddress.ToInt64();
            return true;
        }
        return false;
    }
    public static bool Alive { get { return handle != IntPtr.Zero && Game != null && !Game.HasExited; } }
    public static void Detach() { if (handle != IntPtr.Zero) CloseHandle(handle); handle = IntPtr.Zero; }

    public static bool Read(int rva, byte[] buf, int len) {
        IntPtr rd;
        return ReadProcessMemory(handle, new IntPtr(baseAddr + rva), buf, new IntPtr(len), out rd) && rd.ToInt64() == len;
    }
    [ThreadStatic] static byte[] tmp;
    public static byte U8(int rva) { if (tmp == null) tmp = new byte[8]; return Read(rva, tmp, 1) ? tmp[0] : (byte)0; }
    public static ushort U16(int rva) { if (tmp == null) tmp = new byte[8]; return Read(rva, tmp, 2) ? BitConverter.ToUInt16(tmp, 0) : (ushort)0; }
    [ThreadStatic] static byte[] one;
    public static void W8(int rva, byte v) {
        if (one == null) one = new byte[1];
        one[0] = v; IntPtr wr;
        WriteProcessMemory(handle, new IntPtr(baseAddr + rva), one, new IntPtr(1), out wr);
    }
    public static void W16(int rva, ushort v) { IntPtr wr; WriteProcessMemory(handle, new IntPtr(baseAddr + rva), BitConverter.GetBytes(v), new IntPtr(2), out wr); }
    public static void W32(int rva, int v) { IntPtr wr; WriteProcessMemory(handle, new IntPtr(baseAddr + rva), BitConverter.GetBytes(v), new IntPtr(4), out wr); }
    // Rewrites 4 bytes of code while the game is suspended, so it can never execute a half-written instruction.
    public static bool PatchCode(int rva, byte[] four) {
        IntPtr addr = new IntPtr(baseAddr + rva); IntPtr wr; uint old, dummy; bool ok = false;
        NtSuspendProcess(handle);
        try {
            if (VirtualProtectEx(handle, addr, new IntPtr(4), 0x40, out old)) {   // PAGE_EXECUTE_READWRITE
                ok = WriteProcessMemory(handle, addr, four, new IntPtr(4), out wr);
                VirtualProtectEx(handle, addr, new IntPtr(4), old, out dummy);
                FlushInstructionCache(handle, addr, new IntPtr(4));
            }
        } finally { NtResumeProcess(handle); }
        return ok;
    }
}

// Retargets where the game's input routines read the raw pad byte from.
static class InputSource {
    // Patch sites. Each is an instruction with a RIP-relative disp32 that normally points at PadTemp.
    //   0: P1 routine reads this frame's pad byte      44 0F B6 05 disp   movzx r8d, [PadTemp]
    //   1: P2 routine reads this frame's pad byte      44 0F B6 05 disp   movzx r8d, [PadTemp]
    //   2: P2 routine first copies 2P's pad byte in    88 05 disp         mov [PadTemp], al
    //      (the P1 routine falls straight through into the P2 routine, so with this store sent
    //       elsewhere PadTemp still holds 1P's pad byte when the P2 routine reads it)
    //   3: P1 routine reads last frame's pad byte     0F B6 0D disp      movzx ecx, [P1Prev]
    //      The routine copies that "previous" byte to P1Capture. While recording we feed it the
    //      fresh pad byte instead (and feed zero as the new byte), so 1P does nothing and
    //      1P's real pad byte lands in P1Capture, which the P2 routine then reads.
    //   4: P1 routine stores 1P's held input          44 88 0D disp      mov [P1Input], r9b
    //      The held input is "new AND previous", and while recording "previous" is the pad byte meant for 2P,
    //      so 1P cannot be fed through the two reads. Instead this store is sent elsewhere and the tool
    //      writes P1Input itself (the dummy stance for the character that is not being driven).
    public const int P1Read = 0, P2Read = 1, P2Load = 2, P1PrevRead = 3, P1Held = 4;
    static readonly int[] instr = { Addr.P1ReadInstr, Addr.P2ReadInstr, Addr.P2LoadInstr, Addr.P1PrevReadInstr, Addr.P1HeldStoreInstr };
    static readonly byte[][] opcode = { new byte[] { 0x44, 0x0F, 0xB6, 0x05 }, new byte[] { 0x44, 0x0F, 0xB6, 0x05 }, new byte[] { 0x88, 0x05 }, new byte[] { 0x0F, 0xB6, 0x0D }, new byte[] { 0x44, 0x88, 0x0D } };
    static readonly int[] original = { Addr.PadTemp, Addr.PadTemp, Addr.PadTemp, Addr.P1Prev, Addr.P1Input };
    static readonly int[] current = { Addr.PadTemp, Addr.PadTemp, Addr.PadTemp, Addr.P1Prev, Addr.P1Input };
    public static bool Supported;

    static int ReadTarget(int site) {
        int n = opcode[site].Length; byte[] b = new byte[n + 4];
        if (!Mem.Read(instr[site], b, n + 4)) return -1;
        for (int i = 0; i < n; i++) if (b[i] != opcode[site][i]) return -1;   // not the instruction we expect: unknown game build
        return instr[site] + n + 4 + BitConverter.ToInt32(b, n);
    }
    public static bool Init() {
        Supported = false;
        for (int s = 0; s < instr.Length; s++) {
            int t = ReadTarget(s);
            // accept the pristine target, or one of ours left behind by an earlier run of this tool
            if (t != original[s] && t != Addr.P2PadSource && t != Addr.TestByte && t != Addr.PadTemp && t != Addr.OverrideByte && t != Addr.ZeroByte && t != Addr.JunkByte && t != Addr.P1Capture) return false;
            current[s] = t;
        }
        Supported = true;
        Mem.W8(Addr.OverrideByte, 0); Mem.W8(Addr.ZeroByte, 0);
        return true;
    }
    public static void Set(int site, int targetRva) {
        if (!Supported || current[site] == targetRva) return;
        int n = opcode[site].Length;
        int disp = targetRva - (instr[site] + n + 4);
        if (Mem.PatchCode(instr[site] + n, BitConverter.GetBytes(disp))) current[site] = targetRva;
    }
    public static void Restore() {
        if (!Supported || !Mem.Alive) return;
        for (int s = 0; s < instr.Length; s++) Set(s, original[s]);
    }
}

// Shared state between the UI thread and the input worker thread.
static class State {
    public static volatile bool Running = true;
    public static volatile bool InFight;
    public static volatile bool ShowBoxes = true;
    public static volatile bool RefillHealth = true;
    public static volatile bool FreezeTimer = true;
    public static volatile bool StockMax;          // keep both players' power stocks full
    public static volatile bool CounterHit;        // the first hit on the dummy always counts as a counter hit
    public static volatile int DummySide = 1;      // which player is the dummy: 0 = 1P, 1 = 2P (the other one is you)
    public static volatile int Stance;             // 0 none, 1 crouch, 2 stand guard, 3 crouch guard, 4 jump
    public static volatile bool Recording, TestRec;
    public static volatile bool Playing;
    public static volatile bool Loop;
    public static volatile int PlayIndex;
    public static readonly string[] StanceNames = { "OFF", "CROUCH", "GUARD", "CROUCH GUARD", "JUMP", "RANDOM GUARD" };

    // Recording slots. Each holds one raw 2P pad byte per frame plus 2P's facing at that frame.
    public const int SlotCount = 5;
    public static readonly object RecLock = new object();
    public static readonly List<byte>[] SlotInput = new List<byte>[SlotCount];
    public static readonly List<byte>[] SlotFacing = new List<byte>[SlotCount];
    public static volatile int Slot;        // slot selected for recording / manual playback
    public static volatile int PlaySlot;    // slot being played
    public static volatile bool RandomSlot; // playback picks a random non-empty slot
    public static volatile int MaxDelay;    // playback starts after a random 0..MaxDelay frames
    public static volatile int DelayLeft;
    // Reversal: what 2P does when it becomes free again.
    public static volatile int HitAction;    // when hitstun ends (2P stayed on its feet): 0 off, 1 preset move, 2 slot playback
    public static volatile int DownAction;   // on wake-up after a knockdown (or after a fall breaker): same values
    public static volatile bool Ukemi;       // fall breaker: tap A+B while 2P is falling from a knockdown
    public static volatile bool UkemiRandom; // ... but only on about half of the knockdowns (decided anew for each one)
    public static bool Coin() { return rng.Next(2) == 0; }
    public static int Roll(int n) { return rng.Next(n); }
    public static volatile int GuardAction;  // 0 off, 1 preset move after blockstun, 2 slot after blockstun, 3..5 guard cancel during blockstun
    // Preset moves: up to MoveSlots of them. Those switched on form the set the reversal picks from at random
    // (a new pick after every reversal). MoveMotion / MoveButton are the pick currently armed.
    public const int MoveSlots = 4;
    public static readonly int[] SetMotion = { 6, 6, 6, 6 }, SetButton = { 0, 0, 0, 0 };   // index into Moves.Motions / Moves.Buttons (default 623+A)
    public static readonly bool[] SetOn = { true, false, false, false };
    public static volatile int MoveSlot;     // the one shown in the menu
    public static volatile int MoveMotion = 6, MoveButton;
    public static int MovesOn { get { int n = 0; foreach (bool b in SetOn) if (b) n++; return n; } }
    public static void PickMove() {
        List<int> on = new List<int>();
        for (int i = 0; i < MoveSlots; i++) if (SetOn[i]) on.Add(i);
        int k = on.Count == 0 ? 0 : on[rng.Next(on.Count)];   // nothing switched on: move 1
        MoveMotion = SetMotion[k]; MoveButton = SetButton[k];
    }
    public static volatile int RevDelay;     // extra frames on top of the fastest timing
    public static volatile string RevInfo = "";
    public static volatile bool Test; public static int TestMode = 1, TestRuns = 5, TestP1Motion, TestP1Button; public static bool TestChain; public static byte[] TestP1Seq; public static bool TestDump; public static int[][] TestPoke, TestPokeP, TestSet; public static int TestDist = 0x24;
    // measurement of the input buffer (--exp-lead a,b,c [--exp-gap a,b,c]); CurLead < 0 = normal operation
    public static int[] ExpLeads, ExpGaps; public static volatile int CurLead = -1, CurGap;
    public static volatile int JumpDown = -1;      // (measurements) frames of "down" before a reversal jump; -1 = the entry's default
    public static bool OpenMenuAtStart;   // --menu   // self test: 1 = sweep (knockdown), 2 = standing C
    public static readonly string[] ActionNames = { "OFF", "MOVE", "SLOT" };
    public static readonly string[] GuardNames = { "OFF", "MOVE (after guard)", "SLOT (after guard)", "GUARD CANCEL C+D", "GUARD CANCEL A+B", "GUARD CANCEL 4+A+B" };
    static readonly Random rng = new Random();

    // Input history (run-length: input byte, frames held), newest last. [0] = 1P, [1] = 2P.
    public static volatile bool ShowHistory = true;

    // Damage and frame meter (measured by the input thread, drawn by the overlay). -1 = nothing measured yet.
    public static volatile bool ShowComboDmg = true, ShowLastDmg = true, ShowFrames = true;
    public static volatile int ComboDmg = -1, LastDmg = -1;
    public static volatile bool ShowCounterDmg = true, ShowStun = true, ShowCrush = true;
    public static volatile int CounterDmg = -1, StunHit = -1, StunLeft = -1, CrushHit = -1, CrushLeft = -1;
    public static volatile string FrameInfo = "";

    // Position reset: world X of both players plus the camera X. Start = captured when a round begins.
    public static int[] StartPos, SavedPos;
    public static readonly object HistLock = new object();
    public static readonly List<int[]>[] History = { new List<int[]>(), new List<int[]>() };

    static State() { for (int i = 0; i < SlotCount; i++) { SlotInput[i] = new List<byte>(); SlotFacing[i] = new List<byte>(); } }

    // Starts playback of the selected slot (or a random recorded one). False if nothing is recorded.
    public static bool StartPlayback() {
        lock (RecLock) {
            int slot = Slot;
            if (RandomSlot) {
                List<int> filled = new List<int>();
                for (int i = 0; i < SlotCount; i++) if (SlotInput[i].Count > 0) filled.Add(i);
                if (filled.Count == 0) return false;
                slot = filled[rng.Next(filled.Count)];
            }
            if (SlotInput[slot].Count == 0) return false;
            PlaySlot = slot; PlayIndex = 0;
            DelayLeft = MaxDelay > 0 ? rng.Next(MaxDelay + 1) : 0;
            Playing = true;
            return true;
        }
    }
}

// Once per game frame: records the 2P input, or feeds the next recorded / dummy input.
static class InputWorker {
    [DllImport("winmm.dll")] static extern uint timeBeginPeriod(uint ms);
    [DllImport("winmm.dll")] static extern uint timeEndPeriod(uint ms);

    static byte SwapLR(byte v) {
        int lr = v & 0x0C;
        if (lr == 0x04) return (byte)((v & ~0x0C) | 0x08);
        if (lr == 0x08) return (byte)((v & ~0x0C) | 0x04);
        return v;
    }
    // Guard stances hold "back" only while the opponent threatens (so the dummy doesn't walk away).
    static byte StanceInput(int stance, byte facing, bool threat) {
        byte back = facing == 1 ? (byte)0x04 : (byte)0x08;   // facing 1 = looking right, so back = left
        switch (stance) {
            case 1: return 0x02;
            case 2: return threat ? back : (byte)0;
            case 3: return threat ? (byte)(back | 0x02) : (byte)0x02;
            case 4: return 0x01;
            default: return 0;
        }
    }

    // True while an object shows an active attack box or a "guard" box (the box that makes
    // the opponent enter guard when holding back; it appears from the start of an attack).
    static bool Threatens(byte[] b, int o) {
        int status = b[o + Addr.Status];
        int[] offs = { 0x9F, 0x9A, 0x95, 0x90 }; int[] bits = { 3, 2, 1, 0 };
        for (int i = 0; i < 4; i++) {
            if ((status & (1 << bits[i])) == 0) continue;
            int a = o + offs[i], id = b[a];
            if (b[a + 3] == 0 && b[a + 4] == 0) continue;
            if (id >= 10 && id <= 57) return true;   // 10,11,56,57 = guard boxes, 12..55 = attack boxes
        }
        return false;
    }
    static readonly byte[] p1Buf = new byte[0x200];
    static readonly byte[] poolBuf = new byte[Addr.ObjCount * Addr.ObjSize];
    // swapped: while recording the roles are the other way round, the threat is the (pad driven) dummy
    static bool OpponentThreat(bool swapped = false) {
        if (swapped ? Threatens(p2Buf, 0) : Mem.Read(PlayerAddr, p1Buf, 0x200) && Threatens(p1Buf, 0)) return true;
        if (!Mem.Read(Addr.ObjPool, poolBuf, poolBuf.Length)) return false;
        for (int i = 0; i < Addr.ObjCount; i++) {
            int o = i * Addr.ObjSize;
            if (BitConverter.ToUInt32(poolBuf, o) != 0 && poolBuf[o + Addr.Status] != 0 && Threatens(poolBuf, o)) return true;
        }
        return false;
    }

    // The framework's merged pad byte uses U01 D02 L04 R08 A10 B20 C80 D40; the game wants C40 D80.
    static byte MergedPadToGame(byte v) {
        return (byte)((v & 0x3F) | ((v & 0x80) != 0 ? 0x40 : 0) | ((v & 0x40) != 0 ? 0x80 : 0));
    }
    public static void Run() {
        timeBeginPeriod(1);
        try { Loop(); } finally { InputSource.Restore(); timeEndPeriod(1); }
    }
    static void SampleHistory() {
        if (!State.ShowHistory) return;
        int[] addr = { Addr.P1Input, Addr.P2Input };
        lock (State.HistLock) {
            for (int p = 0; p < 2; p++) {
                int v = Mem.U8(addr[p]);
                List<int[]> h = State.History[p];
                if (h.Count > 0 && h[h.Count - 1][0] == v) { if (h[h.Count - 1][1] < 999) h[h.Count - 1][1]++; }
                else { h.Add(new int[] { v, 1 }); if (h.Count > 18) h.RemoveAt(0); }
            }
        }
    }

    // ---- reversal ---------------------------------------------------------------
    // Measured on the real game: a move starts 2 frames after its button is first read, and a
    // button read 2 frames before 2P becomes free ("T") makes the move start exactly on T.
    // So the fastest reversal needs the button on frame T-2 and the motion before that, which
    // means T has to be known in advance. The routine id at the start of the player struct
    // changes as 2P goes through stun / knockdown / get-up; for each routine we learn how many
    // frames pass from entering it until 2P is free. Once a routine has given the same number
    // twice it is trusted and used to predict T.
    const int ButtonLead = 2;
    const int BufferLead = 6;                   // middle of the 1..9 frame window in which a held button is buffered
    static long absFrame;                       // frames counted since the tool attached
    static readonly byte[] p2Buf = new byte[0x200];
    // Timings: frames from entering a routine until 2P is free. Keyed by character, the routine before it and the
    // routine itself, because the same routine can last differently depending on how 2P got there.
    // Known values come from the per-character tables (wake-up, fall breaker); everything else is measured
    // while playing and kept in learned.txt next to the exe, so each situation only has to be seen once ever.
    static readonly Dictionary<ulong, int> learned = new Dictionary<ulong, int>();
    static bool learnedDirty;
    static ulong Key(int ch, uint prev, uint routine) { return ((ulong)(uint)ch << 48) | ((ulong)(prev & 0xFFFFFF) << 24) | (routine & 0xFFFFFF); }
    const uint FallBreakRoutine = 0x100797;
    static bool Known(int ch, uint prev, uint routine, out int frames) {
        if (learned.TryGetValue(Key(ch, prev, routine), out frames)) return true;
        if (ch >= 0 && ch < CharData.Names.Length) {
            // face down: the table counts from lying down, and the get-up routine that follows is shorter
            // than after a face-up knockdown, so the face-up table must not be used for it
            if (routine == FaceDownLying) { frames = CharData.WakeFaceDown[ch]; return true; }
            if (routine == GetUpRoutine && prev != FaceDownLying) { frames = CharData.WakeFaceUp[ch]; return true; }
            if (routine == FallBreakRoutine) { frames = CharData.FallBreaker[ch]; return true; }
        }
        frames = 0; return false;
    }
    static string LearnedPath { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "learned.txt"); } }
    public static void LoadLearned() {
        try {
            if (!File.Exists(LearnedPath)) return;
            foreach (string line in File.ReadAllLines(LearnedPath)) {
                string[] t = line.Split(' ');
                if (t.Length != 4) continue;
                learned[Key(Convert.ToInt32(t[0], 16), Convert.ToUInt32(t[1], 16), Convert.ToUInt32(t[2], 16))] = int.Parse(t[3]);
            }
        } catch { }
    }
    public static void SaveLearned() {
        if (!learnedDirty) return;
        try {
            List<string> lines = new List<string>();
            foreach (KeyValuePair<ulong, int> e in learned)
                lines.Add(string.Format("{0:X2} {1:X6} {2:X6} {3}", e.Key >> 48, (e.Key >> 24) & 0xFFFFFF, e.Key & 0xFFFFFF, e.Value));
            File.WriteAllLines(LearnedPath, lines.ToArray());
            learnedDirty = false;
        } catch { }
    }
    static readonly List<long[]> entered = new List<long[]>();                           // this episode: { routine, frame entered }
    static bool busy, sawHit, sawBlock, predicted, down; static uint lastRoutine; static long busySince;
    // Routine ids of a knockdown, common to all characters seen. There are several ways down (sweep 0x10064B..,
    // launch 0x100612.., blow-away 0x10069B..); all of them lie between 0x100610 and 0x1006C6, except that the
    // blockstun routines 0x100684..0x10068C sit in the middle. Being thrown onto the face (Daimon's command throw)
    // runs 0x1015C9..0x1015D2 and then lies face down in 0x1015CC. All end in the get-up routine.
    const uint GetUpRoutine = 0x101277, GetUpLast = 0x1006C6, FaceDownLying = 0x1015CC;
    static bool IsKnockdown(uint r) {
        return r == GetUpRoutine || (r >= 0x100610 && r <= GetUpLast && !(r >= 0x100680 && r <= 0x100690)) || (r >= 0x1015C0 && r <= 0x1015DF);
    }
    // Being thrown: the dummy runs routines that belong to the thrower (Mai's C throw 0x10208C..0x102096, her D throw
    // 0x10209C and then 0x101593..0x101596), the hit counter stays 0, and the byte at +0x73 is 1 from the grab until
    // the dummy gets up or breaks the fall. Some throws can be broken with A+B at the landing and some cannot
    // (measured: Mai's C throw can, her D throw cannot); the game decides, so A+B is tapped through all of them.
    const int HitAnim = 0x73;
    static bool thrownNow;
    // The game looks for a fresh A+B press on the last three frames before the landing only (measured on Daimon's
    // D throw: a one-frame press works on exactly three frames, holding the buttons down never does). Tapping every
    // other frame hits that, but only while the game reads every byte we write; when it runs two frames back to back
    // the second one reads the same byte again and the taps can all be missed. The routines of a throw always last
    // the same number of frames, so their length is measured the first time (kept in learned.txt under ThrowKey) and
    // from then on A+B is pressed for the last two frames of each routine, with the buttons up before that.
    const uint ThrowKey = 0xFFFFFE;
    static uint thrownRoutine, seenRoutine; static long thrownEntered;
    static void TrackThrow(uint routine) {
        uint r = thrownNow ? routine : 0;
        if (r == thrownRoutine) return;
        if (thrownRoutine != 0) {
            ulong key = Key(p2Buf[Addr.CharId], ThrowKey, thrownRoutine); int frames = (int)(absFrame - thrownEntered), old;
            if (frames > 0 && frames <= 600) {
                bool had = learned.TryGetValue(key, out old);
                int now = had && old != frames ? 0 : frames;   // 0 = it varies (a hold that can be shaken off): keep tapping
                if (!had || old != now) { learned[key] = now; learnedDirty = true; }
            }
        }
        thrownRoutine = r; thrownEntered = absFrame;
    }
    static bool UkemiPress() {
        int frames;
        if (thrownRoutine != 0 && learned.TryGetValue(Key(p2Buf[Addr.CharId], ThrowKey, thrownRoutine), out frames) && frames >= 4) {
            long i = absFrame + 1 - thrownEntered;   // which frame of the routine reads the byte written now
            return i == frames - 2 || i == frames - 1;
        }
        return (absFrame & 1) == 0;   // tap every other frame
    }
    static bool IsThrown(byte[] b, uint r) { return b[HitAnim] == 1 && r >= 0x101000 && r < 0x103900 && r != GetUpRoutine; }
    // Falling from a hit or being thrown. Once the fall breaker itself has started the tapping must stop:
    // a reversal roll needs a fresh A+B press right after it.
    static bool Falling { get { return busy && sawHit && down && (lastRoutine < 0x101000 || thrownNow) && lastRoutine != GetUpLast && lastRoutine != FallBreakRoutine; } }

    static byte[] script;                       // scripted input, one byte per frame
    static long scriptStart;                    // frame on which script[0] is read by the game
    static long scriptEnd = -1000;              // frame after the last scripted input (for "was it handled?")
    static long pendingPlay = -1;               // frame on which slot playback should start, or -1

    static bool ScriptRunning { get { return script != null && absFrame + 1 >= scriptStart; } }

    // what to do when this episode ends: 0 nothing, 1 preset move, 2 slot playback
    static int EndAction() {
        if (sawHit) { int a = down ? State.DownAction : State.HitAction; return a == 1 || a == 2 ? a : 0; }
        if (sawBlock) { int a = State.GuardAction; return a == 1 || a == 2 ? a : 0; }
        return 0;
    }
    // buttonFrame = frame on which the button (or the first recorded input) should be read
    static long plannedFrame = -1;   // frame on which the scheduled button / first recorded input is due
    static int plannedLead = ButtonLead;   // how many frames before T the scheduled input is aimed
    static byte scriptFacing;        // the side the script was built for (1 = opponent to the right)
    static bool scriptSided, scriptSideChecked;   // lever / dash script: its direction is settled once, when it starts
    // Which way the dummy has to face to look at the opponent, from the two X positions.
    static byte SideFacing(byte fallback) {
        int px = (short)Mem.U16(PlayerAddr + Addr.PosX + 2), dx = BitConverter.ToInt16(p2Buf, Addr.PosX + 2);
        return px > dx ? (byte)1 : px < dx ? (byte)0 : fallback;
    }
    static bool scriptLever;         // the running script only holds the lever (or nothing): a new hit ends it
    const int LeverLead = 4, LeverHold = 60;
    static bool scriptHop;           // the running script is a small jump: up is let go as soon as the jump starts
    static bool plannedBuffered;     // the scheduled move relies on the game's input buffer (button held early)
    // freeFrame = the frame 2P is expected to become free on (T). predictedT = it is a prediction; otherwise
    // 2P is free already and the move simply goes out as soon as possible.
    static void Schedule(int action, long freeFrame, bool predictedT, byte facing) {
        if (State.Playing) return;
        if (action == 1) {
            // Measured input buffer: with the button held down, a move whose button was first read 1..9 frames
            // before T starts on T (or one frame later); 10 or more frames early and nothing comes out at all.
            // So the fastest reversal aims the button at T - BufferLead and holds it until after T, which leaves
            // a few frames of slack on both sides. A requested delay cannot use the buffer: it needs the exact frame.
            // Only command moves get the long buffer. Rolls (A+B) held early never come out, and a plain button
            // held 6 frames early does not come out either, so those use the exact frame too.
            // Lever only (guard, crouch, walk ...) or nothing at all: no button to time. The direction goes in a
            // few frames before T, so a guard is up on the very first frame, and stays for about a second.
            bool lever = Moves.IsLeverOnly(State.MoveMotion, State.MoveButton);
            bool buffered = predictedT && State.RevDelay == 0 && State.CurLead < 0 && !lever && Moves.IsCommandMove(State.MoveMotion);
            // Jumps have no button: the "button frame" is the first frame the up direction is read on.
            bool jump = Moves.IsJump(State.MoveMotion);
            bool dash = Moves.IsDash(State.MoveMotion);   // tap, neutral, tap: timed on the second tap
            int lead = jump ? Moves.JumpLead(State.MoveMotion) : dash ? Moves.DashLead : lever ? LeverLead : ButtonLead;
            long buttonFrame = !predictedT ? freeFrame + State.RevDelay
                             : buffered ? freeFrame - BufferLead : freeFrame - lead + State.RevDelay;
            int hold = buffered ? BufferLead + 5 : jump ? Moves.JumpHold(State.MoveMotion, predictedT) : dash ? Moves.DashHold(State.MoveMotion) : lever ? LeverHold : 3, gap = 0;
            if (State.CurLead >= 0 && predictedT) {   // measurement runs: explicit lead and gap (for a jump the "gap" is how long up is held)
                buttonFrame = freeFrame - State.CurLead; lead = State.CurLead;
                if (jump) hold = State.CurGap > 0 ? State.CurGap : State.CurLead + 8;
                else if (lever) hold = LeverHold;
                else if (dash) hold = Moves.DashHold(State.MoveMotion);
                else { hold = State.CurLead + 4; gap = State.CurGap; }
            }
            plannedLead = lead;
            if (ScriptRunning) {
                // keep a script whose button is already going out, or which aims at (nearly) the same frame
                if (absFrame + 1 >= plannedFrame || Math.Abs(plannedFrame - buttonFrame) <= 2) return;
            }
            // Guard / crouch / dash directions go by where the opponent stands, not by the facing flag: after a
            // throw that leaves the dummy with its back turned (Kyo's D throw) the flag points the wrong way.
            if (lever || dash) facing = SideFacing(facing);
            int bi; byte[] seq = Moves.Build(State.MoveMotion, State.MoveButton, facing, out bi, gap, hold);
            long start = buttonFrame - bi;
            // A long motion does not fit into the 20 frames of a fall breaker at three frames per direction (two half
            // circles: 30), and it cannot start during the fall (see the fall breaker input). So when it does not fit it
            // is entered at two frames per direction, without the first direction when that is being held already, and
            // the button goes in as late as one frame before T: held down, it still comes out on T.
            if (start <= absFrame && predictedT && gap == 0 && Moves.IsLongMotion(State.MoveMotion)) {
                bool held = (Mem.U8(Addr.OverrideByte) & 0x0F) == Moves.FirstDir(State.MoveMotion, facing);
                seq = Moves.Build(State.MoveMotion, State.MoveButton, facing, out bi, 0, Math.Max(hold, BufferLead + 5), true, held);
                start = Math.Max(absFrame + 1, buttonFrame - bi);
            }
            if (start <= absFrame) start = absFrame + 1;   // too late for the whole motion: start right away
            script = seq; scriptStart = start; pendingPlay = -1; plannedFrame = start + bi; plannedBuffered = buffered;
            scriptHop = Moves.IsSmallJump(State.MoveMotion); scriptLever = lever; scriptSided = lever || dash; scriptFacing = facing; scriptSideChecked = false;
        } else if (action == 2) {
            if (ScriptRunning) return;
            long startFrame = predictedT ? freeFrame - ButtonLead + State.RevDelay : freeFrame + State.RevDelay;
            pendingPlay = Math.Max(startFrame, absFrame + 1); script = null; plannedFrame = pendingPlay; plannedBuffered = false;
        }
    }
    static void Track(byte facing) {
        uint routine = BitConverter.ToUInt32(p2Buf, 0);
        // A small jump needs up released within a frame or two of the jump starting, wherever that falls
        // relative to the predicted frame: drop the script the moment a jump routine (0x103970..0x103995) shows.
        if (scriptHop && script != null && ScriptRunning && routine >= 0x103970 && routine <= 0x103995) { scriptEnd = absFrame + 1; script = null; }
        // A block shows as the blockstun routines (0x100684..0x10068C). The stun byte stays 1 from there until
        // 2P is free again, but it is also 1 in a guard pose, at the start of a jump and during a fall breaker,
        // so on its own it does not mean "guarding". (The flag at +0x179 is not set for every character.)
        bool blockRoutine = routine >= 0x100684 && routine <= 0x10068C;
        // a throw does not raise the hit counter, so being thrown or in a knockdown routine counts as "hit" too
        // +0x73 is also 1 in a round intro (seen: Iori, 0x102A1C). Every throw seen starts with a frame of hit stop
        // (0x1005A5) on the thrower and usually on the dummy too, so only that, or an episode already under way,
        // can start one. (p1Buf still holds the other player's struct as it was on the previous frame.)
        thrownNow = IsThrown(p2Buf, routine) && (thrownRoutine != 0 || busy || HitStop(seenRoutine) || HitStop(BitConverter.ToUInt32(p1Buf, 0)));
        seenRoutine = routine; TrackThrow(routine);
        // (after a throw the hit counter is still 0 during the fall breaker, so that routine counts as well)
        bool hitNow = p2Buf[Addr.HitsTaken] > 0 || IsKnockdown(routine) || thrownNow || (busy && routine == FallBreakRoutine);
        bool guardNow = p2Buf[Addr.StunState] == 1 && (blockRoutine || (busy && sawBlock));
        if (!busy) {
            if (!hitNow && !guardNow) return;
            if (hitNow && scriptLever && script != null) { scriptEnd = absFrame + 1; script = null; }   // hit while holding the lever: make room for the next reversal
            busy = true; busySince = absFrame; ukemiNow = State.Coin(); sawHit = false; sawBlock = false; predicted = false; down = false; lastRoutine = 0; entered.Clear();
        }
        sawHit |= hitNow;
        if (absFrame - busySince > 900) { busy = false; return; }   // safety net: never stay "busy" forever
        if (guardNow && !sawBlock) {
            sawBlock = true;
            // guard cancel: has to be pressed during blockstun, so it goes out as soon as the block is seen
            int g = State.GuardAction;
            if (g >= 3 && !State.Recording && !State.Playing) {
                byte back = facing == 1 ? (byte)0x04 : (byte)0x08;
                byte b = g == 3 ? (byte)0xC0 : g == 4 ? (byte)0x30 : (byte)(0x30 | back);
                scriptHop = false; scriptLever = false; scriptSided = false; script = new byte[] { b, b, b }; scriptStart = absFrame + 1 + State.RevDelay; pendingPlay = -1;
            }
        }
        // the status byte keeps bit 7 set on the last frame(s) of blockstun and of getting up
        bool free = !hitNow && !guardNow && (p2Buf[Addr.Status] & 0x80) == 0;
        if (!free) {
            if (routine != lastRoutine) {
                uint prevRoutine = lastRoutine;
                lastRoutine = routine; entered.Add(new long[] { routine, absFrame, prevRoutine });
                if (!down && (IsKnockdown(routine) || thrownNow)) {
                    down = true;   // it turned out to be a knockdown: drop anything planned for a standing hit
                    if (!ScriptRunning) script = null;
                    pendingPlay = -1; predicted = false;
                }
                int known; int action = EndAction();
                // a later routine of the same episode (whose remaining time varies less) replaces an earlier prediction
                // No prediction while being thrown: how long it takes from there depends on whether the fall gets
                // broken, and a script started too early would take the place of the A+B taps. The fall breaker
                // or the get-up routine that follows is predicted as usual.
                if (action != 0 && !State.Recording && !thrownNow && Known(p2Buf[Addr.CharId], prevRoutine, routine, out known)) {
                    Schedule(action, absFrame + known, true, facing);
                    predicted = true;
                }
            }
            return;
        }
        // free on this frame (= T). Was a predicted reversal due on T - ButtonLead (+ delay), give or take a frame?
        busy = false;
        int act = EndAction();
        long early = absFrame - plannedFrame;   // how many frames before T the button was (to be) read
        bool onTime = predicted && act != 0 && (plannedBuffered ? early >= 2 && early <= 9 : Math.Abs(plannedFrame - (absFrame - plannedLead + State.RevDelay)) <= 1);
        bool measuring = State.ExpLeads != null && testRuns >= 2;   // measurement runs: keep what the first two runs learned
        if (!onTime && !measuring) {
            // Learn only from episodes we did not time ourselves: a move that starts exactly on T makes the
            // hit counter clear one frame later than usual, which would spoil the measurement.
            foreach (long[] e in entered) {
                ulong key = Key(p2Buf[Addr.CharId], (uint)e[2], (uint)e[0]); int frames = (int)(absFrame - e[1]); int old;
                if (frames <= 0 || frames > 600) continue;
                if (!learned.TryGetValue(key, out old) || old != frames) { learned[key] = frames; learnedDirty = true; }
            }
        }
        if (act != 0 && !State.Recording) {
            if (onTime) State.RevInfo = "REV on time";
            else if (measuring) State.RevInfo = "measuring lead=" + State.CurLead + " gap=" + State.CurGap;
            else {
                // nothing was planned, or the prediction was off: drop it and act right now
                if (!ScriptRunning) script = null;
                pendingPlay = -1;
                Schedule(act, absFrame + 1, false, facing);
                State.RevInfo = "REV late (learning timing)";
            }
        }
        State.PickMove();   // the next reversal may be a different move of the set
    }

    // ---- self test (started with --test) ------------------------------------------
    // Drives 1P by itself (walk in, then a sweep or a standing C), so the reversal settings can be
    // checked without anyone at the controls. Writes one line per frame to selftest.log.
    const uint IdleRoutine = 0x103965;
    static byte[] testP1Seq; static int testLastX, testStuck;
    static int testPhase, testCount, testRuns; static long testLastMs; static readonly Stopwatch testClock = Stopwatch.StartNew();
    static readonly List<string> testLog = new List<string>(), testDump = new List<string>();
    static void TestStep() {
        Mem.Read(PlayerAddr, p1Buf, 0x200);
        int x1 = BitConverter.ToInt16(p1Buf, Addr.PosX + 2), x2 = BitConverter.ToInt16(p2Buf, Addr.PosX + 2);
        uint r1 = BitConverter.ToUInt32(p1Buf, 0), r2 = BitConverter.ToUInt32(p2Buf, 0);
        byte fwd = p1Buf[Addr.Facing] == 1 ? (byte)0x08 : (byte)0x04; byte o = 0;
        switch (testPhase) {
            case 0: if (r1 == IdleRoutine && (r2 == IdleRoutine || r2 == 0x10399F) && !busy) { if (++testCount >= 40) { testPhase = 1; testCount = 0; } } else testCount = 0; break;
            case 1:   // walk in: to the usual distance, or (--test-dist 0) until the dummy is in the way
                if (x1 == testLastX) testStuck++; else { testStuck = 0; testLastX = x1; }
                if (State.TestDist > 0 ? Math.Abs(x1 - x2) <= State.TestDist : testStuck >= 20) { testPhase = 2; testCount = 0; testStuck = 0; } else o = fwd;
                break;
            case 2:
                if (++testCount >= 20) {
                    testPhase = 3; testCount = 0;
                    if (State.ExpLeads != null) {   // two plain runs to learn the timings, then one run per lead/gap pair
                        int k = testRuns - 2;
                        State.DownAction = k < 0 ? 0 : 1;
                        State.CurLead = k < 0 ? -1 : State.ExpLeads[k];
                        State.CurGap = k < 0 || State.ExpGaps == null ? 0 : State.ExpGaps[Math.Min(k, State.ExpGaps.Length - 1)];
                        testLog.Add("--- run " + (testRuns + 1) + " lead=" + State.CurLead + " gap=" + State.CurGap);
                    } else testLog.Add("--- run " + (testRuns + 1) + " move=" + State.MoveMotion + "/" + State.MoveButton);
                }
                break;
            case 3:
                if (State.TestMode == 1) { o = testCount < 6 ? (byte)0x02 : testCount < 9 ? (byte)0x82 : (byte)0x02; if (++testCount >= 15) { testPhase = 4; testCount = 0; } }
                else if (State.TestMode == 4) {   // 1P performs a preset move (--p1move MOTION BUTTON)
                    if (testCount == 0) { int bi; testP1Seq = Moves.Build(State.TestP1Motion, State.TestP1Button, p1Buf[Addr.Facing], out bi); }
                    o = testP1Seq[Math.Min(testCount, testP1Seq.Length - 1)];
                    if (++testCount >= testP1Seq.Length) { testPhase = 4; testCount = 0; }
                }
                else if (State.TestMode == 5) {   // 1P plays raw input bytes (--p1seq 40x3,00x30,40x3; directions as stored, not mirrored)
                    o = State.TestP1Seq[Math.Min(testCount, State.TestP1Seq.Length - 1)];
                    if (++testCount >= State.TestP1Seq.Length) { testPhase = 4; testCount = 0; }
                }
                else { o = 0x40; if (++testCount >= 3) { testPhase = 4; testCount = 0; } }
                break;
            case 4:
                if (++testCount >= 300) {
                    testPhase = 0; testCount = 0;
                    if (++testRuns >= State.TestRuns) {
                        if (State.TestChain) {   // second half: crouch guard + guard cancel C+D against a standing C
                            State.TestChain = false; State.TestMode = 2; testRuns = 0;
                            State.HitAction = 0; State.DownAction = 0; State.Ukemi = false; State.GuardAction = 3; State.Stance = 3; State.StockMax = true;
                            testLog.Add("=== guard cancel part ===");
                        } else { FlushTestLog(); SaveLearned(); State.Test = false; State.RevInfo = "SELF TEST DONE"; }
                    }
                }
                break;
        }
        Mem.W8(Addr.TestByte, o);
        // research aids: OR bits into the dummy / the player every frame, dump both structs
        if (State.TestPoke != null && testPhase >= 2) foreach (int[] pk in State.TestPoke) Mem.W8(DummyAddr + pk[0], (byte)(Mem.U8(DummyAddr + pk[0]) | pk[1]));
        if (State.TestSet != null && testPhase >= 2) foreach (int[] pk in State.TestSet) Mem.W8(DummyAddr + pk[0], (byte)pk[1]);
        if (State.TestPokeP != null && testPhase >= 2) foreach (int[] pk in State.TestPokeP) Mem.W8(PlayerAddr + pk[0], (byte)(Mem.U8(PlayerAddr + pk[0]) | pk[1]));
        if (State.TestDump && testPhase >= 3 && testCount < 200) testDump.Add("f=" + absFrame + " D " + BitConverter.ToString(p2Buf).Replace("-", "") + " P " + BitConverter.ToString(p1Buf).Replace("-", ""));
        long nowMs = testClock.ElapsedMilliseconds; long dt = nowMs - testLastMs; testLastMs = nowMs;
        if (testPhase >= 3 && testCount < 260)
            testLog.Add(string.Format("dt={11} ch={15:x2} x1={12:x} x2={13:x} p1rt={14:x6} f={0} p2rt={1:x6} hits={2} stun={3} st={4:x2} in={5:x2} y={6:x4} stocks={7} busy={8} script={9} info={10} hp={16} php={17} ov={18:x2}",
                absFrame, r2, p2Buf[Addr.HitsTaken], p2Buf[Addr.StunState], p2Buf[Addr.Status], Mem.U8(DummyInput), BitConverter.ToUInt16(p2Buf, Addr.PosY),
                p2Buf[Addr.Stocks], busy ? 1 : 0, script != null ? (ScriptRunning ? "run" : "wait" + (scriptStart - absFrame - 1)) : "-", State.RevInfo, dt, x1, x2, r1, p2Buf[Addr.CharId], p2Buf[Addr.Health], p1Buf[Addr.Health], Mem.U8(Addr.OverrideByte)));
    }
    public static void FlushTestLog() {
        try { if (State.TestDump) File.WriteAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "selftest.dump"), testDump.ToArray()); } catch { }
        try { File.WriteAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "selftest.log"), testLog.ToArray()); } catch { }
    }

    // The dummy is 2P by default, but either side can be it. "Dummy" = the character the tool drives,
    // "player" = the one you play. (The buffers and the self-test log keep their p1/p2 names: p2Buf is
    // always the dummy and p1Buf always the player.)
    static int DummyAddr { get { return State.DummySide == 1 ? Addr.P2 : Addr.P1; } }
    static int PlayerAddr { get { return State.DummySide == 1 ? Addr.P1 : Addr.P2; } }
    static int DummyInput { get { return State.DummySide == 1 ? Addr.P2Input : Addr.P1Input; } }
    static int PlayerInput { get { return State.DummySide == 1 ? Addr.P1Input : Addr.P2Input; } }
    // the raw pad byte the dummy's routine consumed this frame (each routine keeps it as "previous")
    static int DummyRaw { get { return State.DummySide == 1 ? Addr.P2Raw : Addr.P1Prev; } }

    static int guardFrames; static byte facingNow;
    // Counter hit. Each player has three hurtboxes (5 bytes each from +0x95: type, x, y, rx, ry). Their type is
    // 1 / 2 normally and 3 / 4 while the character is in a special move; an attack that touches a box of type 3 / 4
    // is a counter hit (measured: Kyo standing C does 9 instead of 14-15 only depending on these two bytes).
    // So while the dummy has not been hit yet, its normal boxes are relabelled; once it is in a combo they are left
    // alone, which makes only the first hit a counter. Done on every pass of the loop, because the game writes the
    // types again whenever the animation changes.
    const int HurtBoxes = 0x95;
    static readonly byte[] boxTmp = new byte[11];
    static bool counterForced;
    static void ForceCounter() {
        bool inCombo = p2Buf[Addr.HitsTaken] != 0 || busy;
        if (inCombo && !counterForced) return;
        if (!Mem.Read(DummyAddr + HurtBoxes, boxTmp, 11)) return;
        for (int k = 0; k <= 10; k += 5) {
            byte t = boxTmp[k];
            if (!inCombo) { if (t == 1 || t == 2) Mem.W8(DummyAddr + HurtBoxes + k, (byte)(t + 2)); }
            else if (t == 3 || t == 4) Mem.W8(DummyAddr + HurtBoxes + k, (byte)(t - 2));   // back to normal for the rest of the combo
        }
        counterForced = !inCombo;
    }
    // ---- damage and frame meter -----------------------------------------------------
    // Damage: drops of the dummy's health. A combo lasts while the dummy is being hit (or is in blockstun), so
    // the total starts again with the first hit after it has recovered.
    // Frames, for the player's last attack (measured for Kyo, see README):
    //   - an attack is running while the action id (+0x72) is 0x50 or more (normals 0x50.., specials 0x80..;
    //     walking, crouching and jumping stay below 0x20) and the routine is not one of the movement routines
    //     (0x103960..0x1039AF). It ends when the routine is a movement routine again.
    //   - startup: frames up to and including the first one with a live attack box, or the first one that touches
    //   - total: frames of the attack, without the hit stop (both characters sit in 0x1005A5..0x1005AB for 12
    //     frames after a hit or a block; the first of those is the frame that hit, so 11 are taken off)
    //   - advantage: the frame the dummy leaves hitstun / blockstun minus the frame the player can move again
    // Stun and guard crush: two gauges in the player struct that start at 103 and go down. +0x13E drops with every
    // hit (Kyo close C: 16) and is full again once the dummy has not been hit for 119 frames (countdown at +0x176);
    // +0x146 drops with every blocked attack (Kyo close A: 3) and is full again after 299 frames (word at +0x178).
    // Counter damage: the damage of a combo's first hit when the dummy's hurtboxes were of the counter type (3 / 4,
    // see ForceCounter) on the frame before it was touched.
    const int StunGauge = 0x13E, CrushGauge = 0x146;
    static int mStun = -1, mCrush = -1; static bool mCounterBoxes;
    static int mHp = -1, mCombo, mStop, mStartup, mTotal = -1; static bool mComboOpen;
    static bool mOn, mTouched, mKd, mWait, mTargetWas; static long mStart, mEnd, mLastFrame, mTargetFree; static string mAdv = "--";
    static bool Moving(uint r) { return r >= 0x103960 && r < 0x1039B0; }
    static bool HitStop(uint r) { return r >= 0x1005A0 && r <= 0x1005AF; }
    static void MeterReset() { mHp = -1; mStun = -1; mCrush = -1; mCounterBoxes = false; mOn = false; mWait = false; mComboOpen = false; mTargetWas = false; }
    static void Publish() {
        State.FrameInfo = "STARTUP " + (mStartup > 0 ? mStartup.ToString() : "--") + "  TOTAL " + (mTotal >= 0 ? mTotal.ToString() : "--") + "  ADV " + mAdv;
    }
    static void Meter() {
        if (!Mem.Read(PlayerAddr, p1Buf, 0x200)) return;
        uint pr = BitConverter.ToUInt32(p1Buf, 0), dr = BitConverter.ToUInt32(p2Buf, 0);
        bool targetBusy = p2Buf[Addr.HitsTaken] > 0 || IsKnockdown(dr) || (dr >= 0x100684 && dr <= 0x10068C) || HitStop(dr);
        int hp = p2Buf[Addr.Health];
        bool logIt = false;
        if (mHp >= 0 && hp < mHp) {
            int d = mHp - hp;
            if (!mComboOpen && mCounterBoxes) State.CounterDmg = d;
            mCombo = mComboOpen ? mCombo + d : d; mComboOpen = true;
            State.LastDmg = d; State.ComboDmg = mCombo; logIt = true;
        } else if (!targetBusy) mComboOpen = false;
        mHp = hp;
        if (!targetBusy) {   // what the boxes were before the attack touched (the game relabels them once the dummy is hit)
            mCounterBoxes = false;
            for (int k = 0x95; k <= 0x9F; k += 5) if (p2Buf[k] == 3 || p2Buf[k] == 4) mCounterBoxes = true;
        }
        int stun = p2Buf[StunGauge], crush = p2Buf[CrushGauge];
        if (mStun >= 0 && stun < mStun) { State.StunHit = mStun - stun; logIt = true; }
        if (mCrush >= 0 && crush < mCrush) { State.CrushHit = mCrush - crush; logIt = true; }
        mStun = stun; mCrush = crush; State.StunLeft = stun; State.CrushLeft = crush;
        if (logIt && State.Test) testLog.Add("METER f=" + absFrame + " last=" + State.LastDmg + " combo=" + State.ComboDmg + " counter=" + State.CounterDmg + " stun=" + State.StunHit + "/" + stun + " crush=" + State.CrushHit + "/" + crush);

        long dtf = absFrame - mLastFrame; mLastFrame = absFrame;
        if (mTargetWas && !targetBusy) mTargetFree = absFrame;
        mTargetWas = targetBusy;
        bool playerHurt = p1Buf[Addr.HitsTaken] > 0 || p1Buf[0x73] != 0;   // +0x73 is 1 in the hit animations
        bool changed = false;
        if (mWait) {   // the attack is over, the dummy is still reeling
            if (IsKnockdown(dr)) mKd = true;
            if (!targetBusy) { mWait = false; mAdv = mKd ? "KD" : (absFrame - mEnd).ToString("+0;-0;0"); changed = true; }
        }
        if (!mOn) {
            if (p1Buf[0x72] >= 0x50 && !playerHurt && !Moving(pr) && !HitStop(pr)) {
                mOn = true; mStart = absFrame; mStop = 0; mStartup = 0; mTotal = -1; mTouched = false; mKd = false; mWait = false; mAdv = "--"; changed = true;
            }
        } else if (playerHurt) mOn = false;   // hit out of the attack: nothing to report
        else if (Moving(pr)) {
            mOn = false; mEnd = absFrame; mTotal = (int)(absFrame - mStart) - mStop; changed = true;
            if (mTouched) {
                if (targetBusy) mWait = true;
                else mAdv = mKd ? "KD" : (mTargetFree - mEnd).ToString("+0;-0;0");
            }
        } else if (pr >= 0x1005A6 && HitStop(pr)) mStop += (int)dtf;
        if (mOn) {
            if (targetBusy) mTouched = true;
            if (IsKnockdown(dr)) mKd = true;
            int box = p1Buf[0x90];
            if (mStartup == 0 && (HitStop(pr) || targetBusy || ((p1Buf[Addr.Status] & 1) != 0 && box >= 12 && box <= 55))) { mStartup = (int)(absFrame - mStart) + 1; changed = true; }
        }
        if (changed) { Publish(); if (State.Test) testLog.Add("METER f=" + absFrame + " " + State.FrameInfo + " last=" + State.LastDmg + " combo=" + State.ComboDmg); }
    }
    static int lastPressed, guardPick; static bool wasRec;
   // random guard: the opponent's buttons last frame, and the current pick
    // The input of the dummy stance for this frame. swapped: for the other character, against the dummy (recording).
    static byte StanceByte(int stance, byte facing, bool swapped) {
        int eff = stance;
        if (stance == 2 || stance == 3 || stance == 5) {
            int pressed = Mem.U8(swapped ? DummyInput : PlayerInput) & 0xF0; bool newPress = pressed != 0 && lastPressed == 0; lastPressed = pressed;
            bool threat = pressed != 0 || OpponentThreat(swapped);
            // random guard: standing, crouching or (one time in five) not at all, decided anew for every attack (each new button press)
            if (stance == 5 && threat && (newPress || guardFrames == 0)) guardPick = State.Roll(5);   // 0-1 stand, 2-3 crouch, 4 no guard (1 in 5)
            if (threat) guardFrames = 60;
            else if (guardFrames > 0) guardFrames--;
            if (stance == 5) eff = guardFrames == 0 || guardPick < 2 ? 2 : guardPick < 4 ? 3 : 0;
        } else guardFrames = 0;
        return StanceInput(eff, facing, guardFrames > 0);
    }
    static bool ukemiNow;   // random fall breaker: whether to break the fall in the episode in progress
    static void Loop() {
        ushort lastFrame = 0; bool first = true; int side = State.DummySide;
        while (State.Running) {
            if (!Mem.Alive) { Thread.Sleep(50); continue; }
            if (!State.InFight) {   // menus, intros, win poses: hand the pads back
                State.Playing = false; State.Recording = false;
                script = null; pendingPlay = -1; busy = false; first = true; thrownRoutine = 0; thrownNow = false; SaveLearned(); MeterReset();
                InputSource.Restore(); Thread.Sleep(20); continue;
            }
            if (State.TestRec) { State.TestRec = false; State.Recording = true; }
            ushort frame = Mem.U16(Addr.FrameCounter);
            bool newFrame = first || frame != lastFrame;
            byte facing = facingNow;
            if (newFrame) {
                absFrame += first ? 1 : (ushort)(frame - lastFrame);
                lastFrame = frame; first = false;
                Mem.Read(DummyAddr, p2Buf, 0x200);
                facing = facingNow = p2Buf[Addr.Facing];
                SampleHistory();
                Track(facing);
                Meter();
                if (State.Test) TestStep();
                if (script != null && absFrame + 1 - scriptStart >= script.Length) { scriptEnd = scriptStart + script.Length; script = null; }
                if (pendingPlay >= 0 && absFrame + 1 >= pendingPlay) {
                    pendingPlay = -1;
                    if (!State.Recording && !State.Playing) { State.StartPlayback(); State.DelayLeft = 0; }
                }
            }
            if (State.DummySide != side) {   // the dummy changed sides: forget everything in flight
                side = State.DummySide;
                State.Playing = false; State.Recording = false;
                script = null; pendingPlay = -1; busy = false; guardFrames = 0; MeterReset();
                Mem.W8(Addr.OverrideByte, 0); InputSource.Restore();
            }
            bool rec = State.Recording, play = State.Playing; int stance = State.Stance;
            if (rec != wasRec) { wasRec = rec; guardFrames = 0; Mem.W8(Addr.OverrideByte, 0); }   // the override byte changes hands: start clean
            // Charge moves. Holding "back" all the time would make 2P guard everything, so:
            //   [2]8  holds plain "down" all the time (a crouching 2P can still be hit, and the charge is always ready)
            //   [4]6  holds "back" while 2P cannot act, and all the time only when the dummy is set to crouch guard
            // The held direction is merged with whatever the dummy stance wants.
            bool moveArmed = State.HitAction == 1 || State.DownAction == 1 || State.GuardAction == 1;
            byte hold = 0;
            if (moveArmed && !rec && stance != 4) {
                char h = Moves.HoldDir(State.MoveMotion);
                byte back = facingNow == 1 ? (byte)0x04 : (byte)0x08;
                if (h == '2') hold = 0x02;
                else if (h == '4' && (busy || stance == 3)) hold = back;
            }
            bool ukemi = State.Ukemi && (!State.UkemiRandom || ukemiNow) && Falling && !rec;
            bool scripted = script != null || pendingPlay >= 0 || hold != 0 || ukemi;

            // who drives what
            bool dummy2P = State.DummySide == 1;
            int dummyRead = dummy2P ? InputSource.P2Read : InputSource.P1Read, playerRead = dummy2P ? InputSource.P1Read : InputSource.P2Read;
            if (rec && dummy2P) {   // 1P pad moves 2P, 1P stands still
                InputSource.Set(InputSource.P2Load, Addr.PadTemp);
                InputSource.Set(InputSource.P1PrevRead, Addr.PadTemp);   // "previous" := the fresh 1P pad byte -> copied to P1Capture
                InputSource.Set(InputSource.P1Read, Addr.ZeroByte);      // "new" := nothing pressed
                InputSource.Set(InputSource.P1Held, Addr.JunkByte);      // 1P's held input is written below (the dummy stance)
                InputSource.Set(InputSource.P2Read, Addr.P1Capture);     // 2P consumes 1P's pad byte
            } else if (rec) {       // 2P pad moves 1P, 2P stands still
                // 2P's pad byte is already waiting in P2PadSource when the P1 routine runs (the P2 routine,
                // which runs right after it, picks it up from there), so 1P can simply read it from there.
                InputSource.Set(InputSource.P1PrevRead, Addr.P1Prev); InputSource.Set(InputSource.P1Held, Addr.P1Input);
                InputSource.Set(InputSource.P2Load, Addr.PadTemp);
                InputSource.Set(InputSource.P1Read, Addr.P2PadSource);
                InputSource.Set(InputSource.P2Read, Addr.OverrideByte);
            } else if (play || stance != 0 || scripted || State.Test) {
                InputSource.Set(InputSource.P1PrevRead, Addr.P1Prev); InputSource.Set(InputSource.P1Held, Addr.P1Input);
                InputSource.Set(InputSource.P2Load, Addr.PadTemp);
                InputSource.Set(playerRead, State.Test ? Addr.TestByte : Addr.PadTemp);
                InputSource.Set(dummyRead, Addr.OverrideByte);
            } else InputSource.Restore();

            if (newFrame) {
                if (rec) {
                    lock (State.RecLock) {
                        List<byte> input = State.SlotInput[State.Slot];
                        if (input.Count < 60 * 60) {   // cap at 60 seconds
                            input.Add(Mem.U8(DummyRaw));   // the raw byte, so replaying it reproduces the same presses
                            State.SlotFacing[State.Slot].Add(facing);
                        } else State.Recording = false;
                    }
                    // the character that is not being driven takes the dummy stance (crouch, guard, jump ...), so
                    // the recording is made against the same opponent it will be played back against
                    byte sb = StanceByte(stance, Mem.U8(PlayerAddr + Addr.Facing), true);
                    if (dummy2P) Mem.W8(Addr.P1Input, sb); else Mem.W8(Addr.OverrideByte, sb);
                } else if (ukemi && ScriptRunning) {
                    // The fall is not broken when the lever moves while A+B is pressed (measured: with a direction held
                    // still it is, with the 6-3-2 of a motion running it never is). So a script that is due during the
                    // fall waits: its current direction is held, A+B is tapped, and the script moves back a frame. Once
                    // the fall breaker (or the get-up) starts, the move is planned again from there.
                    byte dir = (byte)(script[absFrame + 1 - scriptStart] & 0x0F);
                    scriptStart++; plannedFrame++;
                    Mem.W8(Addr.OverrideByte, (byte)((UkemiPress() ? 0x30 : 0) | hold | dir));
                } else if (ScriptRunning) {
                    // The direction of a lever / dash script is settled on its first frame (the opponent may have
                    // changed sides since it was planned) and then stays as it is: no flipping half-way through.
                    if (scriptSided && !scriptSideChecked) {
                        scriptSideChecked = true;
                        byte sf = SideFacing(scriptFacing);
                        if (sf != scriptFacing) { for (int k = 0; k < script.Length; k++) script[k] = SwapLR(script[k]); scriptFacing = sf; }
                    }
                    Mem.W8(Addr.OverrideByte, script[absFrame + 1 - scriptStart]);
                } else if (ukemi) {
                    Mem.W8(Addr.OverrideByte, UkemiPress() ? (byte)(0x30 | hold) : hold);   // never letting go of a charge
                } else if (play) {
                    byte v = 0;
                    if (State.DelayLeft > 0) State.DelayLeft--;   // random start delay: stay neutral
                    else {
                        bool finished = false;
                        lock (State.RecLock) {
                            List<byte> input = State.SlotInput[State.PlaySlot];
                            int i = State.PlayIndex;
                            if (i < input.Count) {
                                v = input[i];
                                if (State.SlotFacing[State.PlaySlot][i] != facing) v = SwapLR(v);   // auto-turn
                                State.PlayIndex = i + 1;
                            } else finished = true;
                        }
                        if (finished && !(State.Loop && State.StartPlayback())) State.Playing = false;   // a loop re-rolls slot and delay
                    }
                    Mem.W8(Addr.OverrideByte, v);
                } else if (stance != 0) {
                    // Guard: react to 1P pressing a button (so "back" is already held when the attack
                    // starts) as well as to visible attack/guard boxes, and keep holding for about a second
                    // afterwards. Holding steadily avoids back-neutral-back, which the game reads as a backstep.
                    Mem.W8(Addr.OverrideByte, (byte)(StanceByte(stance, facing, false) | hold));
                } else Mem.W8(Addr.OverrideByte, hold);   // nothing else to feed: neutral, or the charge direction (never leave a scripted input behind)
            }
            // tight polling while frame accuracy matters, otherwise sleep
            if (State.CounterHit) ForceCounter();
            bool armed = State.CounterHit || State.HitAction != 0 || State.DownAction != 0 || State.GuardAction != 0 || State.Ukemi || State.Test;
            if (rec || play || scripted || busy || armed) Thread.SpinWait(2000); else Thread.Sleep(1);
        }
    }
}

// Frames from the start of the get-up routine (or of the fall breaker) until the character can act,
// per character id (the id is the order on the character select screen). Sources:
//   wake-up:      https://k-c-e.jp/kof98/systemanalyze/frame.html  (face-up and face-down knockdowns)
//   fall breaker: https://kofplayers.hatenablog.jp/entry/2016/07/18/225537
// Checked against this game for Yuri (wake-up), Mai and Iori (both): the numbers match frame for frame.
// The id order was confirmed for Kyo, Yuri, Mai and Iori only.
static class CharData {
    public static readonly string[] Names = {
        "Kyo", "Benimaru", "Daimon", "Terry", "Andy", "Joe", "Ryo", "Robert", "Yuri", "Leona", "Ralf", "Clark",
        "Athena", "Kensou", "Chin", "Chizuru", "Mai", "King", "Kim", "Chang", "Choi", "Yashiro", "Shermie", "Chris",
        "Yamazaki", "Mary", "Billy", "Iori", "Mature", "Vice", "Heidern", "Takuma", "Saisyu", "Heavy D!", "Lucky", "Brian",
        "Rugal", "Shingo" };
    public static readonly int[] WakeFaceUp = {
        26, 26, 25, 25, 30, 20, 21, 20, 16, 27, 21, 21,
        21, 25, 29, 29, 21, 26, 21, 31, 26, 24, 31, 29,
        19, 21, 31, 28, 21, 26, 29, 23, 25, 30, 31, 25,
        21, 26 };
    public static readonly int[] WakeFaceDown = {
        32, 45, 44, 40, 40, 35, 35, 35, 33, 45, 34, 30,
        34, 38, 42, 48, 32, 38, 48, 45, 39, 37, 39, 34,
        32, 34, 33, 34, 38, 38, 46, 37, 44, 43, 44, 38,
        34, 32 };
    public static readonly int[] FallBreaker = {
        23, 27, 26, 28, 29, 25, 26, 27, 23, 24, 24, 24,
        33, 28, 24, 27, 20, 25, 28, 24, 30, 27, 22, 20,
        27, 31, 25, 24, 24, 24, 28, 26, 28, 23, 27, 23,
        25, 23 };
    public static string Name(int id) { return id >= 0 && id < Names.Length ? Names[id] : "id " + id.ToString("X2"); }
}

// Preset moves: a motion in numpad notation (6 = towards the opponent) plus buttons.
static class Moves {
    // name shown in the menu, motion in numpad notation, direction to hold beforehand for charge
    // moves ('\0' = none), buttons that the entry fixes by itself (0 = use the "Move: button" setting)
    // Jump: 0 = not a jump, 1 = big jump (hyper hop), 2 = small jump (hop), 3 = no action at all (neutral), 4 = dash / backstep (tap, neutral, tap)
    class Entry { public string Name, Motion; public char Hold; public byte Fixed; public int Jump;
        public Entry(string n, string m, char h, byte f, int j = 0) { Name = n; Motion = m; Hold = h; Fixed = f; Jump = j; } }
    static readonly Entry[] entries = {
        new Entry("(button only)", "", '\0', 0), new Entry("6", "6", '\0', 0), new Entry("4", "4", '\0', 0),
        new Entry("1", "1", '\0', 0), new Entry("2", "2", '\0', 0), new Entry("3", "3", '\0', 0),
        new Entry("623", "623", '\0', 0), new Entry("421", "421", '\0', 0), new Entry("236", "236", '\0', 0), new Entry("214", "214", '\0', 0),
        new Entry("41236", "41236", '\0', 0), new Entry("63214", "63214", '\0', 0), new Entry("632146", "632146", '\0', 0),
        new Entry("236236", "236236", '\0', 0), new Entry("214214", "214214", '\0', 0), new Entry("2363214", "2363214", '\0', 0), new Entry("2141236", "2141236", '\0', 0),
        new Entry("6321463214", "6321463214", '\0', 0), new Entry("4123641236", "4123641236", '\0', 0),   // two half circles (Daimon, Clark)
        new Entry("[4]6 (charge back)", "6", '4', 0), new Entry("[2]8 (charge down)", "8", '2', 0),
        new Entry("[2]9 (charge down, up-forward)", "9", '2', 0), new Entry("[2]7 (charge down, up-back)", "7", '2', 0),   // Mai's Musasabi no Mai goes forward / back
        new Entry("ROLL FORWARD (A+B)", "", '\0', 0x30), new Entry("ROLL BACK (4+A+B)", "4", '\0', 0x30),
        new Entry("BIG JUMP FORWARD (9)", "9", '\0', 0, 1), new Entry("BIG JUMP BACK (7)", "7", '\0', 0, 1), new Entry("SMALL JUMP UP (8)", "8", '\0', 0, 2),
        new Entry("DASH FORWARD (66)", "6", '\0', 0, 4), new Entry("BACKSTEP (44)", "4", '\0', 0, 4),
        new Entry("NO ACTION (neutral)", "", '\0', 0, 3),
    };
    public static readonly string[] Motions = Array.ConvertAll(entries, delegate(Entry e) { return e.Name; });
    public static readonly string[] Buttons = { "A", "B", "C", "D", "A+B", "C+D", "A+B+C", "NONE (lever only)" };
    static readonly byte[] buttonBits = { 0x10, 0x20, 0x40, 0x80, 0x30, 0xC0, 0x70, 0x00 };
    static Entry Get(int motion) { return entries[motion < 0 || motion >= entries.Length ? 0 : motion]; }
    public static bool FixesButton(int motion) { Entry e = Get(motion); return e.Fixed != 0 || e.Jump != 0; }
    public static bool IsJump(int motion) { int j = Get(motion).Jump; return j == 1 || j == 2; }
    // no button involved: "NO ACTION", or any command with the button set to NONE (rolls and jumps bring their own input)
    public static bool IsLeverOnly(int motion, int button) {
        Entry e = Get(motion);
        return e.Jump == 3 || (e.Jump == 0 && e.Fixed == 0 && buttonBits[button < 0 || button >= buttonBits.Length ? 0 : button] == 0);
    }
    public static bool IsDash(int motion) { return Get(motion).Jump == 4; }
    // second tap this many frames before T; a forward dash keeps running while the lever is held
    public const int DashLead = 3;
    public static int DashHold(int motion) { return Get(motion).Motion == "6" ? 20 : 6; }
    public static bool IsSmallJump(int motion) { return Get(motion).Jump == 2; }
    public static bool IsLongMotion(int motion) { Entry e = Get(motion); return e.Jump == 0 && e.Fixed == 0 && e.Hold == (char)0 && e.Motion.Length >= 3; }
    public static byte FirstDir(int motion, byte facing) { string m = Get(motion).Motion; return m.Length > 0 ? Dir(m[0], facing) : (byte)0; }
    // how many frames before the dummy is free the up direction is first read, and how long it is held from then on
    public static int JumpLead(int motion) { return Get(motion).Jump == 1 ? BigJumpLead : SmallJumpLead; }
    public static int JumpHold(int motion, bool predicted) { return Get(motion).Jump == 1 ? (predicted ? BigJumpLead : 0) + 10 : predicted ? SmallJumpLead + 8 : 8; }   // (the small jump is also cut short as soon as the jump starts)
    // Measured (Chizuru, after a sweep). Big jump: "down" for a moment, then up-forward / up-back held; with the up
    // direction first read 2..10 frames before T the dummy is airborne on T+1 (a jump from neutral takes 5 frames
    // to leave the ground) and travels about 174 px instead of 115. Without the "down" it is a normal jump.
    // Small jump: up has to be let go 1..2 frames after T; let go on T or earlier and nothing happens.
    const int BigJumpLead = 6, SmallJumpLead = 3, BigJumpDown = 3;
    // a special / super with a real motion or a charge (as opposed to a button, a direction plus a button, or a roll)
    public static bool IsCommandMove(int motion) { Entry e = Get(motion); return e.Fixed == 0 && (e.Motion.Length >= 2 || e.Hold != (char)0); }

    // Charge moves: the direction to charge, '4' (back) or '2' (down); '\0' for everything else.
    public static char HoldDir(int motion) { return Get(motion).Hold; }

    static byte Dir(char d, byte facing) {
        byte fwd = facing == 1 ? (byte)0x08 : (byte)0x04, back = facing == 1 ? (byte)0x04 : (byte)0x08;
        switch (d) {
            case '6': return fwd;
            case '4': return back;
            case '2': return 0x02;
            case '8': return 0x01;
            case '3': return (byte)(0x02 | fwd);
            case '1': return (byte)(0x02 | back);
            case '9': return (byte)(0x01 | fwd);
            case '7': return (byte)(0x01 | back);
            default: return 0;
        }
    }
    // Three frames per direction: the game only counts a direction held on two consecutive reads, and
    // the third frame is slack in case one write reaches the game a frame late. The last direction is
    // held two frames on its own and then three frames together with the button.
    // buttonIndex = index of the first frame that carries the button.
    // tight: two frames per direction, the least the game counts; skipFirst: the first direction is held already.
    public static byte[] Build(int motion, int button, byte facing, out int buttonIndex, int gap = 0, int hold = 3, bool tight = false, bool skipFirst = false) {
        Entry en = Get(motion); string m = en.Motion;
        byte btn = en.Fixed != 0 ? en.Fixed : buttonBits[button < 0 || button >= buttonBits.Length ? 0 : button];
        List<byte> seq = new List<byte>(); byte lastDir = 0;
        if (en.Jump == 3) { buttonIndex = 0; return new byte[hold]; }   // neutral for `hold` frames
        if (en.Jump == 4) {   // tap, let go, tap again and hold
            byte d = Dir(m[0], facing);
            seq.Add(d); seq.Add(d); seq.Add(d); seq.Add(0); seq.Add(0); seq.Add(0);   // three frames each: survives a frame that reaches the game late
            buttonIndex = seq.Count;
            for (int i = 0; i < hold; i++) seq.Add(d);
            return seq.ToArray();
        }
        if (en.Jump != 0) {   // optional "down" first, then the up direction held for `hold` frames; no button
            int dn = State.JumpDown >= 0 ? State.JumpDown : en.Jump == 1 ? BigJumpDown : 0;
            for (int i = 0; i < dn; i++) seq.Add(0x02);
            buttonIndex = seq.Count;
            for (int i = 0; i < hold; i++) seq.Add(Dir(m[0], facing));
            return seq.ToArray();
        }
        for (int i = 0; i < m.Length; i++) {
            lastDir = Dir(m[i], facing);
            if (i == 0 && skipFirst && m.Length > 1) continue;
            seq.Add(lastDir); seq.Add(lastDir); if (i < m.Length - 1 && !tight) seq.Add(lastDir);
        }
        for (int i = 0; i < gap; i++) seq.Add(0);   // (measurements only) let go of the stick before the button
        buttonIndex = seq.Count;
        for (int i = 0; i < hold; i++) seq.Add((byte)((gap > 0 ? 0 : lastDir) | btn));
        return seq.ToArray();
    }
}

class Overlay : Form {
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr hwnd, out RECT r);
    [DllImport("user32.dll")] static extern bool ClientToScreen(IntPtr hwnd, ref POINT p);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int L, T, R, B; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }

    static readonly Color Key = Color.FromArgb(1, 1, 1);
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    readonly byte[] pool = new byte[Addr.ObjCount * Addr.ObjSize];
    readonly byte[] p1 = new byte[0x200], p2 = new byte[0x200];
    readonly Dictionary<int, bool> keyDown = new Dictionary<int, bool>();
    readonly int[] idleFrames = new int[2];
    // Text is sized in pixels from the height of the game window, and every row height and offset is derived
    // from that size. (A size in points grows with the display scaling while fixed pixel offsets do not, which
    // made the rows overlap on scaled displays and in small windows.)
    Font font = new Font("Consolas", 15f, FontStyle.Bold, GraphicsUnit.Pixel);
    float lh = 19f, chw = 8.3f;   // line height and approximate character width of the current font
    float lineScale { get { return Math.Max(1f, scaleY / 3f); } }   // box outlines keep their weight relative to the picture (1 at about 670px high)
    void FitFont(int clientHeight) {
        // always the same share of the game picture, whatever the resolution (no upper limit: on a 4K
        // screen a capped font left the menu a small box in the middle)
        float px = Math.Max(10f, clientHeight / 42f);
        if (Math.Abs(px - font.Size) < 0.25f) return;
        font.Dispose();
        font = new Font("Consolas", px, FontStyle.Bold, GraphicsUnit.Pixel);
        lh = (float)Math.Ceiling(px * 1.25f); chw = px * 0.55f;
    }
    readonly string cfgPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "overlay.cfg");

    // where the 320x224 game picture sits inside the game window's client area
    float offX, offY, scaleX, scaleY; bool layoutLoaded;
    string message = ""; int messageFrames;
    int lastCw, lastCh, noBoxTicks; bool gameFocused;

    public Overlay() {
        FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; TopMost = true;
        StartPosition = FormStartPosition.Manual; BackColor = Key; TransparencyKey = Key;
        DoubleBuffered = true;
        timer.Interval = 16; timer.Tick += delegate { Tick(); }; timer.Start();
        menuOpen = State.OpenMenuAtStart;
        if (!InputSource.Supported) Say("INPUT HOOK UNAVAILABLE (unknown game build): dummy/rec disabled");
    }
    protected override CreateParams CreateParams {
        get {   // layered + click-through + no activation + hidden from alt-tab
            CreateParams cp = base.CreateParams;
            cp.ExStyle |= 0x80000 | 0x20 | 0x08000000 | 0x80;
            return cp;
        }
    }
    protected override bool ShowWithoutActivation { get { return true; } }

    bool Pressed(Keys k) {
        bool down = (GetAsyncKeyState((int)k) & 0x8000) != 0;
        bool was; keyDown.TryGetValue((int)k, out was);
        keyDown[(int)k] = down;
        return down && !was;
    }
    bool Held(Keys k) { return (GetAsyncKeyState((int)k) & 0x8000) != 0; }
    void Say(string s) { message = s; messageFrames = 180; }

    void LoadLayout(int cw, int ch) {
        scaleY = ch / 224f; scaleX = scaleY; offX = (cw - 320 * scaleX) / 2f; offY = 0;
        try {
            if (File.Exists(cfgPath)) {
                string[] t = File.ReadAllText(cfgPath).Split(',');
                if (t.Length == 6 && int.Parse(t[0]) == cw && int.Parse(t[1]) == ch) {
                    offX = float.Parse(t[2]); offY = float.Parse(t[3]); scaleX = float.Parse(t[4]); scaleY = float.Parse(t[5]);
                }
            }
        } catch { }
        layoutLoaded = true;
    }
    void SaveLayout(int cw, int ch) {
        try { File.WriteAllText(cfgPath, string.Join(",", new string[] { cw.ToString(), ch.ToString(), offX.ToString("R"), offY.ToString("R"), scaleX.ToString("R"), scaleY.ToString("R") })); } catch { }
    }

    void Tick() {
        if (!Mem.Alive) { State.Running = false; Close(); return; }
        // A file named quit.flag next to the exe asks the tool to exit cleanly (same as F12). Scripts should
        // use this instead of killing the process: a kill in the middle of a code patch would leave the game suspended.
        string quitFlag = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "quit.flag");
        if (File.Exists(quitFlag)) { try { File.Delete(quitFlag); } catch { } State.Running = false; Close(); return; }
        IntPtr hwnd = Mem.Game.MainWindowHandle;
        RECT rc; POINT pt = new POINT();
        if (hwnd == IntPtr.Zero || !GetClientRect(hwnd, out rc)) return;
        ClientToScreen(hwnd, ref pt);
        int cw = rc.R - rc.L, ch = rc.B - rc.T;
        if (cw <= 0 || ch <= 0) return;
        if (!layoutLoaded || cw != lastCw || ch != lastCh) { LoadLayout(cw, ch); FitFont(ch); lastCw = cw; lastCh = ch; }
        Bounds = new Rectangle(pt.X, pt.Y, cw, ch);

        bool ok = Mem.Read(Addr.P1, p1, 0x200) && Mem.Read(Addr.P2, p2, 0x200) && Mem.Read(Addr.ObjPool, pool, pool.Length);
        byte push1 = p1[Addr.PushBox], push2 = p2[Addr.PushBox];
        bool wasInFight = State.InFight;
        // A round is on while both players have a push box. Rolls and some other moves drop the push box
        // for a while, so the round only counts as over after it has been missing for two seconds.
        bool boxes = ok && push1 != 0xFF && push2 != 0xFF && push1 != 0 && push2 != 0;
        if (boxes) noBoxTicks = 0; else noBoxTicks++;
        State.InFight = ok && (boxes || (wasInFight && noBoxTicks < 120));
        if (State.InFight && !wasInFight) State.StartPos = CurrentPositions();

        gameFocused = GetForegroundWindow() == hwnd;
        if (gameFocused) HandleKeys(cw, ch);
        if (State.InFight) {
            if (State.RefillHealth) Refill();
            if (State.FreezeTimer && Mem.U8(Addr.Timer) < 0x60) Mem.W8(Addr.Timer, 0x60);
            if (State.StockMax) {
                if (p1[Addr.Stocks] < Addr.MaxStocks) Mem.W8(Addr.P1 + Addr.Stocks, Addr.MaxStocks);
                if (p2[Addr.Stocks] < Addr.MaxStocks) Mem.W8(Addr.P2 + Addr.Stocks, Addr.MaxStocks);
            }
        }
        if (messageFrames > 0) messageFrames--;
        Invalidate();
    }

    void HandleKeys(int cw, int ch) {
        bool shift = Held(Keys.ShiftKey), ctrl = Held(Keys.ControlKey);
        // read every key each tick so edge detection stays correct whichever modifier is held
        bool f1 = Pressed(Keys.F1), f2 = Pressed(Keys.F2), f3 = Pressed(Keys.F3), f4 = Pressed(Keys.F4);
        bool f5 = Pressed(Keys.F5), f6 = Pressed(Keys.F6), f7 = Pressed(Keys.F7), f12 = Pressed(Keys.F12), f9 = Pressed(Keys.F9);
        bool kUp = Pressed(Keys.Up), kDown = Pressed(Keys.Down), kLeft = Pressed(Keys.Left), kRight = Pressed(Keys.Right);
        if (menuOpen && !ctrl) MenuKeys(kUp, kDown, kLeft, kRight);
        bool keyS = Pressed(Keys.S), keyL = Pressed(Keys.L), keyP = Pressed(Keys.P), f8 = Pressed(Keys.F8);
        bool[] digit = new bool[State.SlotCount];
        for (int i = 0; i < State.SlotCount; i++) digit[i] = Pressed(Keys.D1 + i);

        if (shift && !ctrl) {   // Shift + F-key: secondary toggles
            if (f1) { State.ShowHistory = !State.ShowHistory; Say("INPUT HISTORY " + (State.ShowHistory ? "ON" : "OFF")); }
            if (f2) { State.StockMax = !State.StockMax; Say("POWER STOCK MAX " + (State.StockMax ? "ON" : "OFF")); }
            if (f6) { State.RandomSlot = !State.RandomSlot; Say("RANDOM SLOT " + (State.RandomSlot ? "ON" : "OFF")); }
            if (f7) {
                int[] steps = { 0, 15, 30, 60 }; int i = Array.IndexOf(steps, State.MaxDelay);
                State.MaxDelay = steps[(i + 1) % steps.Length];
                Say("RANDOM START DELAY " + (State.MaxDelay == 0 ? "OFF" : "0-" + State.MaxDelay + "f"));
            }
        } else if (!ctrl) {
            if (f1) { State.ShowBoxes = !State.ShowBoxes; Say("HITBOX " + (State.ShowBoxes ? "ON" : "OFF")); }
            if (f2) { State.RefillHealth = !State.RefillHealth; Say("HP REFILL " + (State.RefillHealth ? "ON" : "OFF")); }
            if (f3) { State.Stance = (State.Stance + 1) % State.StanceNames.Length; Say("DUMMY " + State.StanceNames[State.Stance]); }
            if (f4) { State.FreezeTimer = !State.FreezeTimer; Say("INFINITE TIME " + (State.FreezeTimer ? "ON" : "OFF")); }
            if (f5 && InputSource.Supported) {
                if (!State.Recording) {
                    State.Playing = false;
                    lock (State.RecLock) { State.SlotInput[State.Slot].Clear(); State.SlotFacing[State.Slot].Clear(); }
                    State.Recording = true; Say("REC SLOT " + (State.Slot + 1) + (State.DummySide == 1 ? ": your 1P pad now controls 2P" : ": your 2P pad now controls 1P"));
                } else { State.Recording = false; TrimRecording(); Say("REC STOP " + State.SlotInput[State.Slot].Count + "f"); }
            }
            if (f6 && InputSource.Supported) {
                if (State.Playing) { State.Playing = false; Say("PLAY STOP"); }
                else {
                    if (State.Recording) { State.Recording = false; TrimRecording(); }
                    Say(State.StartPlayback() ? "PLAY SLOT " + (State.PlaySlot + 1) : "NOTHING RECORDED");
                }
            }
            if (f7) { State.Loop = !State.Loop; Say("LOOP " + (State.Loop ? "ON" : "OFF")); }
            if (f8) {
                int[] pos = State.SavedPos ?? State.StartPos;
                if (State.InFight && pos != null) { RestorePositions(pos); Say(State.SavedPos != null ? "POSITION: SAVED" : "POSITION: ROUND START"); }
            }
            if (f12) { State.Running = false; Close(); return; }
            if (f9) { menuOpen = !menuOpen; }
        } else {   // Ctrl: slots and files
            for (int i = 0; i < State.SlotCount; i++) {
                if (!digit[i] || State.Recording) continue;
                State.Slot = i; Say("SLOT " + (i + 1) + " (" + State.SlotInput[i].Count + "f)");
            }
            if (keyP && State.InFight) { State.SavedPos = CurrentPositions(); Say("POSITION SAVED (F8 returns here)"); }
            if (keyS) Say(SaveSlots() ? "SAVED recordings.txt" : "SAVE FAILED");
            if (keyL) Say(LoadSlots() ? "LOADED recordings.txt" : "LOAD FAILED (no recordings.txt?)");
        }

        if (ctrl) {   // layout adjustment
            bool changed = false; float step = Held(Keys.ShiftKey) ? 8f : 1f;
            if (Held(Keys.Left)) { offX -= step; changed = true; }
            if (Held(Keys.Right)) { offX += step; changed = true; }
            if (Held(Keys.Up)) { offY -= step; changed = true; }
            if (Held(Keys.Down)) { offY += step; changed = true; }
            if (Held(Keys.PageUp)) { scaleX *= 1.002f; scaleY *= 1.002f; changed = true; }
            if (Held(Keys.PageDown)) { scaleX /= 1.002f; scaleY /= 1.002f; changed = true; }
            if (Held(Keys.Home)) { scaleX *= 1.002f; changed = true; }
            if (Held(Keys.End)) { scaleX /= 1.002f; changed = true; }
            if (Pressed(Keys.D0)) { try { File.Delete(cfgPath); } catch { } LoadLayout(cw, ch); Say("LAYOUT RESET"); }
            else if (changed) { SaveLayout(cw, ch); messageFrames = 0; }
        }
    }

    // ---- menu ---------------------------------------------------------------------
    // F9 opens it; Up/Down pick a row, Left/Right change the value.
    class MenuItem {
        public string Name; public Func<string> Value; public Action<int> Change;
        public bool Arrows;   // the value is a command: its numpad digits are drawn as arrows
        public MenuItem(string name, Func<string> value, Action<int> change) { Name = name; Value = value; Change = change; }
    }
    bool menuOpen; int menuRow; List<MenuItem> menu;
    static int Wrap(int v, int delta, int count) { return ((v + delta) % count + count) % count; }
    static string OnOff(bool b) { return b ? "ON" : "OFF"; }

    void BuildMenu() {
        int[] delays = { 0, 15, 30, 60 };
        menu = new List<MenuItem> {
            new MenuItem("-- REVERSAL --", null, null),
            new MenuItem("After hit (standing)", delegate { return State.ActionNames[State.HitAction]; }, delegate(int d) { State.HitAction = Wrap(State.HitAction, d, State.ActionNames.Length); }),
            new MenuItem("After knockdown", delegate { return State.ActionNames[State.DownAction]; }, delegate(int d) { State.DownAction = Wrap(State.DownAction, d, State.ActionNames.Length); }),
            new MenuItem("After guard", delegate { return State.GuardNames[State.GuardAction]; }, delegate(int d) { State.GuardAction = Wrap(State.GuardAction, d, State.GuardNames.Length); }) { Arrows = true },
            new MenuItem("Move number", delegate {
                    string on = ""; for (int i = 0; i < State.MoveSlots; i++) if (State.SetOn[i]) on += " " + (i + 1);
                    return (State.MoveSlot + 1) + " of " + State.MoveSlots + "  (in use:" + (on == "" ? " 1" : on) + (State.MovesOn > 1 ? ", random)" : ")");
                }, delegate(int d) { State.MoveSlot = Wrap(State.MoveSlot, d, State.MoveSlots); }),
            new MenuItem("Move: use", delegate { return OnOff(State.SetOn[State.MoveSlot]); }, delegate(int d) { State.SetOn[State.MoveSlot] = !State.SetOn[State.MoveSlot]; State.PickMove(); }),
            new MenuItem("Move: command", delegate { return Moves.Motions[State.SetMotion[State.MoveSlot]]; }, delegate(int d) { State.SetMotion[State.MoveSlot] = Wrap(State.SetMotion[State.MoveSlot], d, Moves.Motions.Length); State.PickMove(); }) { Arrows = true },
            new MenuItem("Move: button", delegate { return Moves.FixesButton(State.SetMotion[State.MoveSlot]) ? "(set by command)" : Moves.Buttons[State.SetButton[State.MoveSlot]]; }, delegate(int d) { State.SetButton[State.MoveSlot] = Wrap(State.SetButton[State.MoveSlot], d, Moves.Buttons.Length); State.PickMove(); }),
            new MenuItem("Delay (frames)", delegate { return State.RevDelay == 0 ? "0 (fastest)" : "+" + State.RevDelay; }, delegate(int d) { State.RevDelay = Math.Max(0, Math.Min(60, State.RevDelay + d)); }),
            new MenuItem("Fall breaker (A+B)", delegate { return !State.Ukemi ? "OFF" : State.UkemiRandom ? "RANDOM" : "ON"; }, delegate(int d) {
                    int m = Wrap((!State.Ukemi ? 0 : State.UkemiRandom ? 2 : 1), d, 3); State.UkemiRandom = m == 2; State.Ukemi = m != 0; }),
            new MenuItem("-- DUMMY / PLAYBACK --", null, null),
            new MenuItem("Dummy side", delegate { return State.DummySide == 1 ? "2P (you play 1P)" : "1P (you play 2P)"; }, delegate(int d) { State.DummySide = 1 - State.DummySide; }),
            new MenuItem("Dummy", delegate { return State.StanceNames[State.Stance]; }, delegate(int d) { State.Stance = Wrap(State.Stance, d, State.StanceNames.Length); }),
            new MenuItem("Slot", delegate { return (State.Slot + 1) + " (" + State.SlotInput[State.Slot].Count + "f)"; }, delegate(int d) { if (!State.Recording) State.Slot = Wrap(State.Slot, d, State.SlotCount); }),
            new MenuItem("Random slot", delegate { return OnOff(State.RandomSlot); }, delegate(int d) { State.RandomSlot = !State.RandomSlot; }),
            new MenuItem("Loop", delegate { return OnOff(State.Loop); }, delegate(int d) { State.Loop = !State.Loop; }),
            new MenuItem("Random start delay", delegate { return State.MaxDelay == 0 ? "OFF" : "0-" + State.MaxDelay + "f"; }, delegate(int d) { State.MaxDelay = delays[Wrap(Math.Max(0, Array.IndexOf(delays, State.MaxDelay)), d, delays.Length)]; }),
            new MenuItem("-- GAME --", null, null),
            new MenuItem("HP refill", delegate { return OnOff(State.RefillHealth); }, delegate(int d) { State.RefillHealth = !State.RefillHealth; }),
            new MenuItem("Power stock max", delegate { return OnOff(State.StockMax); }, delegate(int d) { State.StockMax = !State.StockMax; }),
            new MenuItem("Counter hit (first hit)", delegate { return OnOff(State.CounterHit); }, delegate(int d) { State.CounterHit = !State.CounterHit; }),
            new MenuItem("Infinite time", delegate { return OnOff(State.FreezeTimer); }, delegate(int d) { State.FreezeTimer = !State.FreezeTimer; }),
            new MenuItem("-- DISPLAY --", null, null),
            new MenuItem("Hitboxes", delegate { return OnOff(State.ShowBoxes); }, delegate(int d) { State.ShowBoxes = !State.ShowBoxes; }),
            new MenuItem("Combo damage", delegate { return OnOff(State.ShowComboDmg); }, delegate(int d) { State.ShowComboDmg = !State.ShowComboDmg; }),
            new MenuItem("Last hit damage", delegate { return OnOff(State.ShowLastDmg); }, delegate(int d) { State.ShowLastDmg = !State.ShowLastDmg; }),
            new MenuItem("Counter damage", delegate { return OnOff(State.ShowCounterDmg); }, delegate(int d) { State.ShowCounterDmg = !State.ShowCounterDmg; }),
            new MenuItem("Stun value", delegate { return OnOff(State.ShowStun); }, delegate(int d) { State.ShowStun = !State.ShowStun; }),
            new MenuItem("Guard crush value", delegate { return OnOff(State.ShowCrush); }, delegate(int d) { State.ShowCrush = !State.ShowCrush; }),
            new MenuItem("Frame data", delegate { return OnOff(State.ShowFrames); }, delegate(int d) { State.ShowFrames = !State.ShowFrames; }),
            new MenuItem("Input history", delegate { return OnOff(State.ShowHistory); }, delegate(int d) { State.ShowHistory = !State.ShowHistory; }),
        };
        menuRow = 1;
    }
    void MenuKeys(bool up, bool down, bool left, bool right) {
        if (menu == null) BuildMenu();
        int step = down ? 1 : up ? -1 : 0;
        if (step != 0) { do { menuRow = Wrap(menuRow, step, menu.Count); } while (menu[menuRow].Change == null); }   // skip headings
        if (left) menu[menuRow].Change(-1);
        if (right) menu[menuRow].Change(1);
    }
    void DrawMenu(Graphics g) {
        if (menu == null) BuildMenu();
        // sized from the font; rows are squeezed if the window is too low to hold them all
        float w = Math.Min(lastCw - 8, chw * 58), head = lh * 1.5f, foot = lh * 1.4f;
        float rowH = Math.Min(lh, (lastCh - 8 - head - foot) / menu.Count);
        float hgt = menu.Count * rowH + head + foot;
        float x = (lastCw - w) / 2f, y = Math.Max(4, (lastCh - hgt) / 2f);
        using (SolidBrush back = new SolidBrush(Color.FromArgb(16, 20, 32))) g.FillRectangle(back, x, y, w, hgt);
        using (Pen border = new Pen(Color.Silver, 1f)) g.DrawRectangle(border, x, y, w, hgt);
        g.DrawString("TRAINING MENU", font, Brushes.White, x + chw, y + lh * 0.2f);
        for (int i = 0; i < menu.Count; i++) {
            float ry = y + head + i * rowH; MenuItem it = menu[i];
            if (it.Change == null) { g.DrawString(it.Name, font, Brushes.Gray, x + chw, ry); continue; }
            bool sel = i == menuRow;
            if (sel) using (SolidBrush hi = new SolidBrush(Color.FromArgb(40, 70, 130))) g.FillRectangle(hi, x + 4, ry, w - 8, rowH);
            g.DrawString(it.Name, font, sel ? Brushes.White : Brushes.Silver, x + chw * 2.5f, ry);
            Brush vb = sel ? Brushes.Yellow : Brushes.Silver; float vx = x + chw * 25;
            if (!it.Arrows) g.DrawString((sel ? "< " : "  ") + it.Value() + (sel ? " >" : ""), font, vb, vx, ry);
            else {
                if (sel) g.DrawString("<", font, vb, vx, ry);
                float ex = DrawCommand(g, it.Value(), vb, sel ? Color.Yellow : Color.Silver, vx + chw * 2, ry);
                if (sel) g.DrawString(">", font, vb, ex + chw, ry);
            }
        }
        g.DrawString("Up/Down select  Left/Right change  F9 close", font, Brushes.Gray, x + chw, y + hgt - foot + lh * 0.15f);
    }

    // Text in which the numpad digits 1-9 are drawn as arrows (6 = forward, shown as "right"). Returns the x after it.
    float DrawCommand(Graphics g, string s, Brush brush, Color color, float x, float y) {
        int[] bits = { 0, 0x06, 0x02, 0x0A, 0x04, 0, 0x08, 0x05, 0x01, 0x09 };   // numpad digit -> U01 D02 L04 R08
        int i = 0;
        while (i < s.Length) {
            if (s[i] >= '1' && s[i] <= '9' && s[i] != '5') {
                DrawArrow(g, bits[s[i] - '0'], x + chw * 1.3f, y + lh * 0.55f, color, lh / 16f * 0.75f);
                x += chw * 2; i++;
            } else {
                int j = i; while (j < s.Length && !(s[j] >= '1' && s[j] <= '9' && s[j] != '5')) j++;
                g.DrawString(s.Substring(i, j - i), font, brush, x, y);
                x += chw * (j - i); i = j;
            }
        }
        return x;
    }

    // drop the silent lead-in and tail of a recording
    void TrimRecording() {
        lock (State.RecLock) {
            List<byte> input = State.SlotInput[State.Slot], facing = State.SlotFacing[State.Slot];
            int first = input.FindIndex(delegate(byte b) { return b != 0; });
            if (first < 0) { input.Clear(); facing.Clear(); return; }
            int last = input.FindLastIndex(delegate(byte b) { return b != 0; });
            int len = last - first + 2; if (first + len > input.Count) len = input.Count - first;
            List<byte> i2 = input.GetRange(first, len), f2 = facing.GetRange(first, len);
            input.Clear(); input.AddRange(i2); facing.Clear(); facing.AddRange(f2);
        }
    }

    int[] CurrentPositions() {
        return new int[] { BitConverter.ToInt16(p1, Addr.PosX + 2), BitConverter.ToInt16(p2, Addr.PosX + 2), Mem.U16(Addr.CameraX) };
    }
    // Writes both players' X (fraction cleared) and the camera. Positions outside the camera's view
    // would be clamped to the screen edge by the game, hence the camera is moved together with them.
    void RestorePositions(int[] pos) {
        Mem.W16(Addr.CameraX, (ushort)pos[2]);
        Mem.W32(Addr.P1 + Addr.PosX, pos[0] << 16);
        Mem.W32(Addr.P2 + Addr.PosX, pos[1] << 16);
    }

    // recordings.txt next to the exe: one line per slot, "<input bytes as hex>;<facing bytes as hex>"
    string SlotsPath { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "recordings.txt"); } }
    static string ToHex(List<byte> b) { return BitConverter.ToString(b.ToArray()).Replace("-", ""); }
    static List<byte> FromHex(string s) {
        List<byte> r = new List<byte>();
        for (int i = 0; i + 1 < s.Length; i += 2) r.Add(Convert.ToByte(s.Substring(i, 2), 16));
        return r;
    }
    bool SaveSlots() {
        try {
            string[] lines = new string[State.SlotCount];
            lock (State.RecLock) for (int i = 0; i < State.SlotCount; i++) lines[i] = ToHex(State.SlotInput[i]) + ";" + ToHex(State.SlotFacing[i]);
            File.WriteAllLines(SlotsPath, lines);
            return true;
        } catch { return false; }
    }
    bool LoadSlots() {
        try {
            if (State.Recording || State.Playing) return false;
            string[] lines = File.ReadAllLines(SlotsPath);
            lock (State.RecLock) {
                for (int i = 0; i < State.SlotCount && i < lines.Length; i++) {
                    string[] parts = lines[i].Split(';');
                    if (parts.Length != 2) continue;
                    List<byte> input = FromHex(parts[0]), facing = FromHex(parts[1]);
                    if (input.Count != facing.Count) continue;
                    State.SlotInput[i].Clear(); State.SlotInput[i].AddRange(input);
                    State.SlotFacing[i].Clear(); State.SlotFacing[i].AddRange(facing);
                }
            }
            return true;
        } catch { return false; }
    }

    // One history row: direction arrow (as pressed, not mirrored by facing), buttons, frames held.
    static string HistoryText(int input, int frames) {
        string s = ((input & 0x10) != 0 ? "A" : " ") + ((input & 0x20) != 0 ? "B" : " ") + ((input & 0x40) != 0 ? "C" : " ") + ((input & 0x80) != 0 ? "D" : " ");
        return s + " " + frames.ToString().PadLeft(3);
    }
    // Arrow drawn as lines (the font has no diagonal arrows). cx, cy = centre of a 14px cell.
    static void DrawArrow(Graphics g, int input, float cx, float cy, Color color, float size) {   // size: 1 = for a 16px line
        int dx = ((input & 8) != 0 ? 1 : 0) - ((input & 4) != 0 ? 1 : 0);
        int dy = ((input & 2) != 0 ? 1 : 0) - ((input & 1) != 0 ? 1 : 0);   // screen y grows downwards
        if (dx == 0 && dy == 0) return;
        float len = ((dx != 0 && dy != 0) ? 4.5f : 6f) * size;   // keep diagonals the same visual length
        float tx = cx + dx * len, ty = cy + dy * len, bx = cx - dx * len, by = cy - dy * len;
        // arrowhead: two short strokes back from the tip, 40 degrees either side of the shaft
        double ang = Math.Atan2(by - ty, bx - tx); float head = 5f * size;
        PointF h1 = new PointF(tx + (float)Math.Cos(ang + 0.7) * head, ty + (float)Math.Sin(ang + 0.7) * head);
        PointF h2 = new PointF(tx + (float)Math.Cos(ang - 0.7) * head, ty + (float)Math.Sin(ang - 0.7) * head);
        for (int pass = 0; pass < 2; pass++) {   // black underlay first, so the arrow reads on any background
            using (Pen pen = new Pen(pass == 0 ? Color.Black : color, (pass == 0 ? 4f : 2f) * Math.Max(1f, size * 0.9f))) {
                g.DrawLine(pen, bx, by, tx, ty); g.DrawLine(pen, tx, ty, h1.X, h1.Y); g.DrawLine(pen, tx, ty, h2.X, h2.Y);
            }
        }
    }
    void DrawHistory(Graphics g) {
        float top = offY + 34 * scaleY + (2 + GaugeRows) * lh + 4;   // below the HP, gauge and hit-count lines
        // copy under the lock and draw afterwards: the input thread must never wait for a repaint
        List<int[]>[] copy = new List<int[]>[2];
        lock (State.HistLock) { for (int p = 0; p < 2; p++) { copy[p] = new List<int[]>(); foreach (int[] e in State.History[p]) copy[p].Add(new int[] { e[0], e[1] }); } }
        {
            for (int p = 0; p < 2; p++) {
                List<int[]> h = copy[p];
                float x = p == 0 ? offX + 4 * scaleX : offX + 320 * scaleX - chw * 11 - lh;
                for (int i = h.Count - 1, row = 0; i >= 0; i--, row++) {
                    float y = top + row * lh;
                    DrawArrow(g, h[i][0], x + lh * 0.45f, y + lh * 0.5f, row == 0 ? Color.White : Color.Silver, lh / 16f);
                    Label(g, HistoryText(h[i][0], h[i][1]), x + lh, y, row == 0 ? Brushes.White : Brushes.Silver);
                }
            }
        }
    }

    // refill once a player has been out of a combo for a second
    void Refill() {
        byte[][] ps = { p1, p2 }; int[] bases = { Addr.P1, Addr.P2 };
        for (int i = 0; i < 2; i++) {
            byte hp = ps[i][Addr.Health];
            if (hp >= Addr.MaxHealth || ps[i][Addr.HitsTaken] != 0) { idleFrames[i] = 0; continue; }
            if (++idleFrames[i] >= 60) { Mem.W8(bases[i] + Addr.Health, Addr.MaxHealth); idleFrames[i] = 0; }
        }
    }

    // ---- drawing -------------------------------------------------------------
    enum BoxKind { Vuln, Attack, Guard, ProjVuln, ProjAttack, Push }
    static BoxKind? KindOf(int id, bool projectile) {   // kof98 box id table from the FBNeo hitbox script
        if (id >= 1 && id <= 9) return BoxKind.Vuln;
        if (id == 10 || id == 11 || id == 56 || id == 57) return BoxKind.Guard;
        if (id >= 12 && id <= 55) return projectile ? BoxKind.ProjAttack : BoxKind.Attack;
        if (id >= 58 && id <= 63) return BoxKind.ProjVuln;
        return null;
    }
    static Color ColorOf(BoxKind k) {
        switch (k) {
            case BoxKind.Vuln: return Color.FromArgb(119, 119, 255);
            case BoxKind.Attack: return Color.FromArgb(255, 0, 0);
            case BoxKind.Guard: return Color.FromArgb(204, 204, 255);
            case BoxKind.ProjVuln: return Color.FromArgb(0, 255, 255);
            case BoxKind.ProjAttack: return Color.FromArgb(255, 102, 255);
            default: return Color.FromArgb(0, 255, 0);
        }
    }
    void DrawObject(Graphics g, byte[] b, int o, bool projectile) {
        int sx = BitConverter.ToInt16(b, o + Addr.ScreenX);
        int sy = BitConverter.ToInt16(b, o + Addr.PosY) - 16;
        int flip = b[o + Addr.Facing] == 1 ? -1 : 1;      // box offsets are authored for a left-facing sprite
        int status = b[o + Addr.Status];
        // {offset, active bit (-1 = push box)}
        int[,] list = { { 0xA4, -1 }, { 0x9F, 3 }, { 0x9A, 2 }, { 0x95, 1 }, { 0x90, 0 } };
        for (int i = 0; i < 5; i++) {
            int a = o + list[i, 0], bit = list[i, 1];
            int id = b[a]; int vx = (sbyte)b[a + 1], vy = (sbyte)b[a + 2], rx = b[a + 3], ry = b[a + 4];
            if (rx == 0 && ry == 0 && vx == 0 && vy == 0) continue;
            BoxKind kind;
            if (bit < 0) { if (id == 0xFF || projectile) continue; kind = BoxKind.Push; }
            else {
                if ((status & (1 << bit)) == 0) continue;
                BoxKind? k = KindOf(id, projectile); if (k == null) continue;
                if ((k == BoxKind.Attack || k == BoxKind.ProjAttack) && bit == 1) continue;
                kind = k.Value;
            }
            float cx = sx + vx * flip, cy = sy + vy;
            RectangleF r = new RectangleF(offX + (cx - rx) * scaleX, offY + (cy - ry) * scaleY, rx * 2 * scaleX, ry * 2 * scaleY);
            using (Pen pen = new Pen(ColorOf(kind), (kind == BoxKind.Push ? 1f : 2f) * lineScale)) g.DrawRectangle(pen, r.X, r.Y, r.Width, r.Height);
        }
        if (!projectile) {   // axis cross
            float ax = offX + sx * scaleX, ay = offY + sy * scaleY;
            float arm = 8 * lineScale;
            using (Pen axis = new Pen(Color.White, lineScale)) { g.DrawLine(axis, ax - arm, ay, ax + arm, ay); g.DrawLine(axis, ax, ay - arm, ax, ay + arm); }
        }
    }
    void Label(Graphics g, string s, float x, float y, Brush brush) {
        g.DrawString(s, font, Brushes.Black, x + 1, y + 1); g.DrawString(s, font, brush, x, y);
    }
    // Damage and frame data: up to six lines in the middle of the screen, from the row of the HP labels down.
    // Each one has its own switch in the menu; a line that is off leaves no gap.
    static string Num(int v) { return v >= 0 ? v.ToString() : "--"; }
    void DrawMeter(Graphics g, int combo, int last, string frames) { DrawMeter(g, combo, last, frames, State.CounterDmg, State.StunHit, State.StunLeft, State.CrushHit, State.CrushLeft); }
    void DrawMeter(Graphics g, int combo, int last, string frames, int counter, int stun, int stunLeft, int crush, int crushLeft) {
        float y = offY + 34 * scaleY;
        string[] lines = {
            State.ShowComboDmg ? "COMBO DMG " + Num(combo) : null,
            State.ShowLastDmg ? "LAST DMG " + Num(last) : null,
            State.ShowCounterDmg ? "COUNTER DMG " + Num(counter) : null,
            State.ShowStun ? "STUN DMG " + Num(stun) : null,
            State.ShowCrush ? "GUARD DMG " + Num(crush) : null,
            State.ShowFrames ? (frames != "" ? frames : "STARTUP --  TOTAL --  ADV --") : null };
        foreach (string s in lines) {
            if (s == null) continue;
            Label(g, s, offX + 160 * scaleX - s.Length * chw / 2, y, Brushes.Aqua);
            y += lh;
        }
    }
    // Stun and guard crush of both players, under the HP labels and in the same form: what has built up so far /
    // the amount at which the character is stunned or the guard breaks. (The game counts both down from 103.)
    const int StunGauge = 0x13E, CrushGauge = 0x146;
    static int GaugeRows { get { return (State.ShowStun ? 1 : 0) + (State.ShowCrush ? 1 : 0); } }
    float DrawGauges(Graphics g, byte[] a, byte[] b, float y) {
        int max = Addr.MaxHealth;
        if (State.ShowStun) {
            Label(g, "STUN " + Math.Max(0, max - a[StunGauge]) + "/" + max, offX + 20 * scaleX, y, Brushes.White);
            Label(g, "STUN " + Math.Max(0, max - b[StunGauge]) + "/" + max, offX + 250 * scaleX, y, Brushes.White);
            y += lh;
        }
        if (State.ShowCrush) {
            Label(g, "GUARD " + Math.Max(0, max - a[CrushGauge]) + "/" + max, offX + 20 * scaleX, y, Brushes.White);
            Label(g, "GUARD " + Math.Max(0, max - b[CrushGauge]) + "/" + max, offX + 250 * scaleX, y, Brushes.White);
            y += lh;
        }
        return y;
    }
    protected override void OnPaint(PaintEventArgs e) {
        Graphics g = e.Graphics;
        if (!gameFocused) return;   // never draw over other windows
        g.TextRenderingHint = TextRenderingHint.SingleBitPerPixelGridFit;   // no anti-aliasing against the colour key
        if (State.InFight) {
            if (State.ShowBoxes) {
                for (int i = 0; i < Addr.ObjCount; i++) {
                    int o = i * Addr.ObjSize;
                    if (BitConverter.ToUInt32(pool, o) == 0 || pool[o + Addr.Status] == 0) continue;
                    DrawObject(g, pool, o, true);
                }
                DrawObject(g, p1, 0, false); DrawObject(g, p2, 0, false);
            }
            float top = offY + 34 * scaleY;
            Label(g, "HP " + p1[Addr.Health] + "/" + Addr.MaxHealth, offX + 20 * scaleX, top, Brushes.White);
            Label(g, "HP " + p2[Addr.Health] + "/" + Addr.MaxHealth, offX + 250 * scaleX, top, Brushes.White);
            float row = DrawGauges(g, p1, p2, top + lh);
            if (p2[Addr.HitsTaken] > 0) Label(g, p2[Addr.HitsTaken] + " HIT", offX + 20 * scaleX, row, Brushes.Yellow);
            if (p1[Addr.HitsTaken] > 0) Label(g, p1[Addr.HitsTaken] + " HIT", offX + 250 * scaleX, row, Brushes.Yellow);
            DrawMeter(g, State.ComboDmg, State.LastDmg, State.FrameInfo);
        }
        string mode = State.Recording ? "REC S" + (State.Slot + 1) + " " + State.SlotInput[State.Slot].Count + "f"
                    : State.Playing ? "PLAY S" + (State.PlaySlot + 1) + " " + (State.DelayLeft > 0 ? "wait " + State.DelayLeft : State.PlayIndex + "/" + State.SlotInput[State.PlaySlot].Count)
                    : "DUMMY(" + (State.DummySide == 1 ? "2P" : "1P") + ") " + State.StanceNames[State.Stance];
        string opts = "S" + (State.Slot + 1) + (State.RandomSlot ? " RND" : "") + (State.Loop ? " LOOP" : "") + (State.StockMax ? " PWR" : "") + (State.CounterHit ? " CH" : "") + (State.MaxDelay > 0 ? " DLY" + State.MaxDelay : "")
                    + (State.HitAction != 0 ? " HIT:" + State.ActionNames[State.HitAction] : "") + (State.DownAction != 0 ? " DOWN:" + State.ActionNames[State.DownAction] : "") + (State.Ukemi ? (State.UkemiRandom ? " UKEMI:RND" : " UKEMI") : "") + (State.GuardAction != 0 ? " GUARD:" + (State.GuardAction >= 3 ? "GC" : State.GuardNames[State.GuardAction].Substring(0, 4)) : "");
        string line = (State.InFight ? "" : "(waiting for a round) ") + mode + " [" + opts + "]  F1 box F2 hp F3 dummy F4 time F5 rec F6 play F7 loop F8 pos F9 menu F12 quit";
        if (State.InFight && State.ShowHistory) DrawHistory(g);
        Label(g, line, 6, lastCh - lh - 4, State.Recording ? Brushes.Red : Brushes.Lime);
        if (messageFrames > 0) Label(g, message, 6, lastCh - 2 * lh - 6, Brushes.Yellow);
        else if ((State.HitAction != 0 || State.DownAction != 0 || State.GuardAction != 0 || State.Test) && State.RevInfo != "") Label(g, State.RevInfo, 6, lastCh - 2 * lh - 6, Brushes.Silver);
        if (menuOpen) DrawMenu(g);
        if (Held(Keys.ControlKey)) {
            using (Pen pen = new Pen(Color.Orange, 1f)) g.DrawRectangle(pen, offX, offY, 320 * scaleX - 1, 224 * scaleY - 1);
            Label(g, string.Format("layout x={0:0} y={1:0} sx={2:0.000} sy={3:0.000}  Ctrl+arrows move, PgUp/PgDn size, Home/End width, 0 reset", offX, offY, scaleX, scaleY), 6, lastCh - 3 * lh - 8, Brushes.Orange);
        }
    }

    // --preview WIDTH HEIGHT FILE : draws the menu, the status line and sample input history for a game window
    // of that size into a PNG, without the game. Used to check the layout at different window sizes.
    static void Preview(int w, int h, string path) {
        using (Overlay o = new Overlay()) using (Bitmap bmp = new Bitmap(w, h)) using (Graphics g = Graphics.FromImage(bmp)) {
            o.timer.Stop();
            // sizes come from the game window, not from this form (a form cannot be larger than the desktop)
            o.lastCw = w; o.lastCh = h; o.LoadLayout(w, h); o.FitFont(h);
            g.Clear(Color.FromArgb(40, 60, 90));
            g.TextRenderingHint = TextRenderingHint.SingleBitPerPixelGridFit;
            lock (State.HistLock) {
                int[][] sample = { new[] { 0x02, 12 }, new[] { 0x0A, 3 }, new[] { 0x08, 2 }, new[] { 0x18, 4 }, new[] { 0x00, 146 }, new[] { 0x05, 7 }, new[] { 0x40, 3 } };
                foreach (int[] e in sample) { State.History[0].Add(e); State.History[1].Add(e); }
            }
            o.DrawHistory(g);
            float top = o.offY + 34 * o.scaleY;
            o.Label(g, "HP 103/103", o.offX + 20 * o.scaleX, top, Brushes.White);
            byte[] pa = new byte[0x200], pb = new byte[0x200]; pa[StunGauge] = 103; pa[CrushGauge] = 103; pb[StunGauge] = 87; pb[CrushGauge] = 100;
            o.Label(g, "3 HIT", o.offX + 20 * o.scaleX, o.DrawGauges(g, pa, pb, top + o.lh), Brushes.Yellow);
            o.Label(g, "HP 87/103", o.offX + 250 * o.scaleX, top, Brushes.White);
            o.DrawMeter(g, 23, 9, "STARTUP 13  TOTAL 31  ADV -12", 14, 16, 87, 3, 100);
            o.Label(g, "DUMMY GUARD [S1 DOWN:MOVE UKEMI]  F1 box F2 hp F3 dummy F4 time F5 rec F6 play F7 loop F8 pos F9 menu F12 quit", 6, h - o.lh - 4, Brushes.Lime);
            o.Label(g, "REV on time", 6, h - 2 * o.lh - 6, Brushes.Silver);
            State.GuardAction = 5; State.SetMotion[0] = 12; State.SetOn[1] = true; o.BuildMenu(); o.menuRow = 6;   // show a command with arrows
            if (Environment.GetEnvironmentVariable("KOF98_PREVIEW_NOMENU") == null) o.DrawMenu(g);
            bmp.Save(path);
        }
    }

    [STAThread]
    static void Main() {
        SetProcessDPIAware();
        string[] pv = Environment.GetCommandLineArgs();
        if (pv.Length == 5 && pv[1] == "--preview") { Preview(int.Parse(pv[2]), int.Parse(pv[3]), pv[4]); return; }
        if (!Mem.Attach()) {
            MessageBox.Show("KingOfFighters98UM_x64.exe is not running (or could not be opened).", "KOF98 Trainer");
            return;
        }
        InputSource.Init();
        InputWorker.LoadLearned();
        // optional presets, mainly for the self test:  --down N --hit N --ukemi --guard N --motion N --button N --delay N --stance N --stock --test MODE RUNS
        string[] argv = Environment.GetCommandLineArgs();
        for (int i = 1; i < argv.Length; i++) {
            Func<int> next = delegate { int v; return i + 1 < argv.Length && int.TryParse(argv[i + 1], out v) ? v : 0; };
            switch (argv[i]) {
                case "--wake": case "--down": State.DownAction = next(); i++; break;
                case "--hit": State.HitAction = next(); i++; break;
                case "--ukemi": State.Ukemi = true; break;
                case "--ukemi-random": State.Ukemi = true; State.UkemiRandom = true; break;
                case "--p1seq": { List<byte> q = new List<byte>(); foreach (string t in argv[++i].Split(',')) { string[] kv = t.Split('x'); for (int n = 0; n < int.Parse(kv[1]); n++) q.Add(Convert.ToByte(kv[0], 16)); } State.TestP1Seq = q.ToArray(); break; }
                case "--dump": State.TestDump = true; break;
                case "--rec": State.TestRec = true; break;   // start recording at once (to check what the other character does meanwhile)
                case "--poke": case "--poke-p": case "--set": { List<int[]> q = new List<int[]>(); bool pl = argv[i] == "--poke-p", st = argv[i] == "--set"; foreach (string t in argv[++i].Split(',')) { string[] kv = t.Split('='); q.Add(new int[] { Convert.ToInt32(kv[0], 16), Convert.ToInt32(kv[1], 16) }); } if (st) State.TestSet = q.ToArray(); else if (pl) State.TestPokeP = q.ToArray(); else State.TestPoke = q.ToArray(); break; }
                case "--p1move": State.TestP1Motion = next(); i++; State.TestP1Button = next(); i++; break;
                case "--exp-lead": if (i + 1 < argv.Length) { State.ExpLeads = Array.ConvertAll(argv[++i].Split(','), int.Parse); } break;
                case "--exp-gap": if (i + 1 < argv.Length) { State.ExpGaps = Array.ConvertAll(argv[++i].Split(','), int.Parse); } break;
                case "--guard": State.GuardAction = next(); i++; break;
                case "--motion": State.SetMotion[0] = next(); State.PickMove(); i++; break;
                case "--button": State.SetButton[0] = next(); State.PickMove(); i++; break;
                case "--add-move": {   // --add-move MOTION BUTTON: one more move for the random set
                    int k = Array.IndexOf(State.SetOn, false);
                    if (k >= 0 && i + 2 < argv.Length) { State.SetMotion[k] = int.Parse(argv[i + 1]); State.SetButton[k] = int.Parse(argv[i + 2]); State.SetOn[k] = true; State.PickMove(); }
                    i += 2; break;
                }
                case "--delay": State.RevDelay = next(); i++; break;
                case "--test-dist": State.TestDist = next(); i++; break;
                case "--jump-down": State.JumpDown = next(); i++; break;
                case "--stance": State.Stance = next(); i++; break;
                case "--side": State.DummySide = next() == 1 ? 0 : 1; i++; break;   // --side 1 = the dummy is 1P, --side 2 = 2P
                case "--stock": State.StockMax = true; break;
                case "--counter": State.CounterHit = true; break;
                case "--no-meter": State.ShowComboDmg = false; State.ShowLastDmg = false; State.ShowFrames = false; State.ShowCounterDmg = false; State.ShowStun = false; State.ShowCrush = false; break;
                case "--menu": State.OpenMenuAtStart = true; break;
                case "--test": State.TestMode = next(); i++; if (State.TestMode == 3) { State.TestMode = 1; State.TestChain = true; } State.TestRuns = Math.Max(1, next()); i++; State.Test = true; break;
            }
        }
        if (State.ExpLeads != null) State.TestRuns = 2 + State.ExpLeads.Length;
        Thread worker = new Thread(InputWorker.Run); worker.IsBackground = true; worker.Priority = ThreadPriority.AboveNormal; worker.Start();
        Application.EnableVisualStyles();
        Application.Run(new Overlay());
        State.Running = false; worker.Join(1000);
        if (State.Test) InputWorker.FlushTestLog();
        InputWorker.SaveLearned();
        InputSource.Restore(); Mem.Detach();
    }
}
