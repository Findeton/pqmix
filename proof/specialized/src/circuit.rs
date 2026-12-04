//! A Boolean circuit emitted in a fixed order, with no materialized gate list.
//! Simplification depends only on public constants and wire identity.
pub type Shares = [u64; 3];
pub type Byte = [Bit; 8];

#[derive(Clone, Copy, Debug)]
pub struct Bit {
    // The low bit indicates a complement. IDs zero and one denote constants.
    id: u64,
    shares: Shares,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Counts {
    pub inputs: u64,
    pub ands: u64,
    pub xors: u64,
    pub nots: u64,
}

/// Each word position represents one repetition of a three-party computation.
pub trait GateEngine {
    fn lane_mask(&self) -> u64;
    fn input(&mut self, clear: bool) -> Shares;
    fn and(&mut self, a: Shares, b: Shares) -> Shares;
}

pub struct Circuit<'engine> {
    engine: Option<&'engine mut dyn GateEngine>,
    lanes: u64,
    next: u64,
    counts: Counts,
}

impl Default for Circuit<'static> {
    fn default() -> Self {
        Self::new()
    }
}

impl Circuit<'static> {
    pub fn new() -> Self {
        Self {
            engine: None,
            lanes: 1,
            next: 2,
            counts: Counts::default(),
        }
    }
}

impl<'engine> Circuit<'engine> {
    pub fn with_engine(engine: &'engine mut dyn GateEngine) -> Self {
        let lanes = engine.lane_mask();
        assert_ne!(lanes, 0, "empty circuit lane mask");
        Self {
            engine: Some(engine),
            lanes,
            next: 2,
            counts: Counts::default(),
        }
    }

    #[inline]
    pub fn counts(&self) -> Counts {
        self.counts
    }

    #[inline]
    pub fn shares(&self, b: Bit) -> Shares {
        b.shares
    }

    #[inline]
    pub fn constant(&self, value: bool) -> Bit {
        Bit {
            id: u64::from(value),
            shares: [if value { self.lanes } else { 0 }; 3],
        }
    }

    #[inline]
    fn wire(&mut self, shares: Shares) -> Bit {
        let id = self.next;
        self.next = self
            .next
            .checked_add(2)
            .expect("circuit wire counter exhausted");
        Bit { id, shares }
    }

    #[inline]
    pub fn input(&mut self, clear: bool) -> Bit {
        self.counts.inputs += 1;
        let shares = match self.engine.as_deref_mut() {
            Some(engine) => engine.input(clear),
            None => [u64::from(clear); 3],
        };
        self.wire(shares)
    }

    #[inline]
    pub fn not(&mut self, a: Bit) -> Bit {
        if a.id < 2 {
            return self.constant(a.id == 0);
        }
        self.counts.nots += 1;
        Bit {
            id: a.id ^ 1,
            shares: a.shares.map(|s| s ^ self.lanes),
        }
    }

    #[inline]
    pub fn xor(&mut self, a: Bit, b: Bit) -> Bit {
        if a.id < 2 {
            return if a.id == 0 { b } else { self.not(b) };
        }
        if b.id < 2 {
            return if b.id == 0 { a } else { self.not(a) };
        }
        if a.id >> 1 == b.id >> 1 {
            return self.constant(a.id != b.id);
        }
        self.counts.xors += 1;
        self.wire([
            a.shares[0] ^ b.shares[0],
            a.shares[1] ^ b.shares[1],
            a.shares[2] ^ b.shares[2],
        ])
    }

    #[inline]
    pub fn and(&mut self, a: Bit, b: Bit) -> Bit {
        if a.id == 0 || b.id == 0 {
            return self.constant(false);
        }
        if a.id == 1 || a.id == b.id {
            return b;
        }
        if b.id == 1 {
            return a;
        }
        if a.id == (b.id ^ 1) {
            return self.constant(false);
        }
        self.counts.ands += 1;
        let shares = match self.engine.as_deref_mut() {
            Some(engine) => engine.and(a.shares, b.shares),
            None => [a.shares[0] & b.shares[0]; 3],
        };
        self.wire(shares)
    }

    #[inline]
    pub fn byte(&self, value: u8) -> Byte {
        std::array::from_fn(|i| self.constant((value >> i) & 1 != 0))
    }

    pub fn bytes(&self, value: &[u8]) -> Vec<Byte> {
        value.iter().map(|&b| self.byte(b)).collect()
    }

    #[inline]
    pub fn input_byte(&mut self, value: u8) -> Byte {
        std::array::from_fn(|i| self.input((value >> i) & 1 != 0))
    }

    /// Only the private clear evaluator can expose the value of a wire.
    pub fn observe(&self, b: Bit) -> bool {
        assert!(self.engine.is_none(), "cannot expose a proof wire");
        b.shares[0] != 0
    }

    pub fn reveal_byte(&self, byte: Byte) -> u8 {
        byte.iter()
            .enumerate()
            .fold(0, |v, (i, b)| v | (u8::from(self.observe(*b)) << i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truth_table_and_shape_are_independent_of_private_bits() {
        let mut shape = None;
        for a in [true, false] {
            for b in [true, false] {
                let mut c = Circuit::new();
                let x = c.input(a);
                let y = c.input(b);
                let free = c.xor(x, y);
                let nonlinear = c.and(x, y);
                let nx = c.not(x);
                let opposite = c.and(nx, x);
                let one = c.xor(nx, x);
                assert_eq!(c.observe(free), a ^ b);
                assert_eq!(c.observe(nonlinear), a & b);
                assert!(!c.observe(opposite));
                assert!(c.observe(one));
                assert_eq!(c.counts().ands, 1);
                assert_eq!(c.counts(), *shape.get_or_insert(c.counts()));
            }
        }
    }
}
