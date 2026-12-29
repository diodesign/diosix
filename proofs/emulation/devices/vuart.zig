// Formal proofs for Virtual 16550A UART register, DLAB, FIFO, and IRQ safety
// (INV-DEV-002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const emu = @import("emulation");
const vuart = emu.vuart;
const VirtualUart = vuart.VirtualUart;

pub const panic = ziguard.panic;

const MockFifo = struct {
    rx: [4]u8 = @splat(0),
    rx_head: usize = 0,
    rx_len: usize = 0,
    tx_count: usize = 0,
    last_tx: u8 = 0,

    fn out(ctx: ?*anyopaque, byte: u8) void {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        self.tx_count +%= 1;
        self.last_tx = byte;
    }

    fn pop(ctx: ?*anyopaque) ?u8 {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        if (self.rx_head >= self.rx_len) return null;
        const b = self.rx[self.rx_head];
        self.rx_head += 1;
        return b;
    }

    fn peek(ctx: ?*anyopaque) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        return self.rx_head < self.rx_len;
    }
};

pub export fn proof_vuart_regs_dlab_fifo_and_irq() void {
    var fifo = MockFifo{};
    fifo.rx_len = ziguard.anyRange(usize, 0, 2);
    fifo.rx[0] = ziguard.any(u8);
    fifo.rx[1] = ziguard.any(u8);

    var uart = VirtualUart{
        .out_ctx = &fifo,
        .out_ctx_fn = MockFifo.out,
        .in_ctx_fn = MockFifo.pop,
        .peek_in_ctx_fn = MockFifo.peek,
    };

    // 1. DLAB=1 multiplexes DLL/DLM without touching TX/RX/IER/THRE.
    const lcr_val = ziguard.any(u8);
    const dlab_on = (lcr_val & vuart.LCR_DLAB) != 0;
    uart.write(vuart.UART_REG_LCR, lcr_val);
    ziguard.assert(
        uart.read(vuart.UART_REG_LCR) == lcr_val,
        "INV-DEV-002: LCR read-back matches written value",
    );

    const w0 = ziguard.any(u8);
    const w1 = ziguard.any(u8);
    const prev_ier = uart.ier;
    const prev_rx_head = fifo.rx_head;
    uart.write(vuart.UART_REG_RBR_THR_DLL, w0);
    uart.write(vuart.UART_REG_IER_DLM, w1);

    if (dlab_on) {
        ziguard.assert(
            fifo.tx_count == 0 and uart.ier == prev_ier,
            "INV-DEV-002: DLAB=1 writes never emit TX or alter IER",
        );
        ziguard.assert(
            uart.read(vuart.UART_REG_RBR_THR_DLL) == w0 and
                uart.read(vuart.UART_REG_IER_DLM) == w1,
            "INV-DEV-002: DLAB=1 reads back DLL and DLM latches",
        );
        ziguard.assert(
            fifo.rx_head == prev_rx_head,
            "INV-DEV-002: DLAB=1 RBR read never pops RX FIFO",
        );
    } else {
        ziguard.assert(
            fifo.tx_count == 1 and fifo.last_tx == w0,
            "INV-DEV-002: DLAB=0 THR write emits exact TX byte",
        );
        ziguard.assert(
            uart.read(vuart.UART_REG_IER_DLM) == w1,
            "INV-DEV-002: DLAB=0 IER write/read round-trips",
        );
        ziguard.assert(
            uart.thre_ip == ((w1 & vuart.IER_THRI) != 0),
            "INV-DEV-002: IER write sets thre_ip iff IER_THRI enabled",
        );
    }

    // 2. LSR, MSR, and out-of-range offsets are read-only / fail-closed.
    const oob_off = ziguard.anyRange(u8, 8, 255);
    uart.write(vuart.UART_REG_LSR, ziguard.any(u8));
    uart.write(vuart.UART_REG_MSR, ziguard.any(u8));
    uart.write(oob_off, ziguard.any(u8));
    const lsr = uart.read(vuart.UART_REG_LSR);
    const has_rx = uart.hasRxData();
    ziguard.assert(
        lsr == (vuart.LSR_THRE_TEMT | (if (has_rx) vuart.LSR_DR else 0)),
        "INV-DEV-002: LSR always reports THRE|TEMT plus exact RX DR bit",
    );
    ziguard.assert(
        uart.read(vuart.UART_REG_MSR) == vuart.MSR_CARRIER_DSR_CTS,
        "INV-DEV-002: MSR always returns constant modem status",
    );
    ziguard.assert(
        uart.read(oob_off) == 0,
        "INV-DEV-002: out-of-range UART offsets always read as 0",
    );

    // 3. IIR priority: RDI > THRI > NO_INT, and THRI ack clears thre_ip.
    const iir = uart.read(vuart.UART_REG_IIR_FCR);
    if ((uart.ier & vuart.IER_RDI) != 0 and has_rx) {
        ziguard.assert(
            iir == (vuart.IIR_FIFO_BITS | vuart.IIR_RDI),
            "INV-DEV-002: IIR prioritizes RDI when RX data is pending",
        );
    } else if ((uart.ier & vuart.IER_THRI) != 0 and
        iir == (vuart.IIR_FIFO_BITS | vuart.IIR_THRI))
    {
        ziguard.assert(
            !uart.thre_ip and
                uart.read(vuart.UART_REG_IIR_FCR) ==
                    vuart.IIR_FIFO_ENABLED_16550A,
            "INV-DEV-002: reading THRI IIR clears thre_ip atomically",
        );
    } else {
        ziguard.assert(
            iir == vuart.IIR_FIFO_ENABLED_16550A,
            "INV-DEV-002: idle IIR returns IIR_FIFO_ENABLED_16550A",
        );
    }

    // 4. Draining RX FIFO with DLAB=0 stays strictly within [0, rx_len].
    uart.write(vuart.UART_REG_LCR, vuart.LCR_8N1);
    const b0 = uart.read(vuart.UART_REG_RBR_THR_DLL);
    const b1 = uart.read(vuart.UART_REG_RBR_THR_DLL);
    const b2 = uart.read(vuart.UART_REG_RBR_THR_DLL);
    ziguard.assert(
        fifo.rx_head == fifo.rx_len and !uart.hasRxData() and b2 == 0,
        "INV-DEV-002: RX FIFO drains cleanly and empty reads return 0",
    );
    if (fifo.rx_len >= 1) {
        ziguard.assert(
            b0 == fifo.rx[0],
            "INV-DEV-002: first popped RX byte matches FIFO[0]",
        );
    }
    if (fifo.rx_len == 2) {
        ziguard.assert(
            b1 == fifo.rx[1],
            "INV-DEV-002: second popped RX byte matches FIFO[1]",
        );
    }

    ziguard.cover(dlab_on);
    ziguard.cover(!dlab_on and iir == (vuart.IIR_FIFO_BITS | vuart.IIR_RDI));
    ziguard.cover(!dlab_on and iir == (vuart.IIR_FIFO_BITS | vuart.IIR_THRI));
    ziguard.cover(fifo.rx_len == 2);
}
