//! 一长串一行一条的文字。规则可能有几十万条，分成一块一块地放，看完一块放掉一块。

/// 一块放多少文字。
const BLOCK: usize = 256 << 10;

#[derive(Debug, Clone, Default)]
struct Block {
    text: String,
    /// 每一条到 `text` 的哪里为止。
    ends: Vec<u32>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Lines {
    blocks: Vec<Block>,
    len: usize,
}

impl Lines {
    /// 不是文字的那种也要占一个位置，放空的。
    pub(crate) fn push(&mut self, line: &str) {
        let full = self.blocks.last().is_none_or(|b| b.text.len() + line.len() > BLOCK);
        if full {
            self.blocks.push(Block::default());
        }
        let Some(block) = self.blocks.last_mut() else { return };
        block.text.push_str(line);
        block.ends.push(u32::try_from(block.text.len()).unwrap_or(u32::MAX));
        self.len += 1;
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// 照次序一条一条看，看完的放掉。
    pub(crate) fn each(self, mut see: impl FnMut(&str)) {
        for Block { text, ends } in self.blocks {
            let mut from = 0;
            for end in ends {
                let end = end as usize;
                see(text.get(from..end).unwrap_or_default());
                from = end;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_comes_back_in_order() {
        let mut lines = Lines::default();
        let long = "长".repeat(BLOCK / 2);
        let want = ["", "一", &long, "二", "", &long, "三"];
        want.iter().for_each(|line| lines.push(line));
        assert_eq!(lines.len(), want.len());
        let mut got = Vec::new();
        lines.each(|line| got.push(line.to_owned()));
        assert_eq!(got, want);
    }
}
