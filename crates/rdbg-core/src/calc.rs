use crate::error::{RdbgError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Number(u64),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    LParen,
    RParen,
}

impl Token {
    fn label(&self) -> String {
        match self {
            Self::Number(value) => format!("{value}"),
            Self::Plus => String::from("+"),
            Self::Minus => String::from("-"),
            Self::Star => String::from("*"),
            Self::Slash => String::from("/"),
            Self::Percent => String::from("%"),
            Self::Amp => String::from("&"),
            Self::Pipe => String::from("|"),
            Self::Caret => String::from("^"),
            Self::Tilde => String::from("~"),
            Self::Shl => String::from("<<"),
            Self::Shr => String::from(">>"),
            Self::LParen => String::from("("),
            Self::RParen => String::from(")"),
        }
    }
}

fn expression_error(message: impl Into<String>) -> RdbgError {
    RdbgError::Expression(message.into())
}

fn parse_number_token(chars: &[char], index: &mut usize) -> Result<Token> {
    let start = *index;
    while *index < chars.len()
        && (chars[*index].is_ascii_alphanumeric() || chars[*index] == '_')
    {
        *index += 1;
    }
    let raw: String = chars[start..*index].iter().filter(|c| **c != '_').collect();
    let lower = raw.to_ascii_lowercase();
    let (radix, digits) = if let Some(rest) = lower.strip_prefix("0x") {
        (16, rest)
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2, rest)
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8, rest)
    } else {
        (10, lower.as_str())
    };
    if digits.is_empty() {
        return Err(expression_error(format!("invalid number: {raw}")));
    }
    u64::from_str_radix(digits, radix)
        .map(Token::Number)
        .map_err(|_| expression_error(format!("invalid number: {raw}")))
}

fn tokenize(expr: &str) -> Result<Vec<Token>> {
    let chars: Vec<char> = expr.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }
        if ch.is_ascii_digit() {
            tokens.push(parse_number_token(&chars, &mut index)?);
            continue;
        }
        let next = chars.get(index + 1).copied();
        let token = match (ch, next) {
            ('<', Some('<')) => {
                index += 1;
                Token::Shl
            }
            ('>', Some('>')) => {
                index += 1;
                Token::Shr
            }
            ('+', _) => Token::Plus,
            ('-', _) => Token::Minus,
            ('*', _) => Token::Star,
            ('/', _) => Token::Slash,
            ('%', _) => Token::Percent,
            ('&', _) => Token::Amp,
            ('|', _) => Token::Pipe,
            ('^', _) => Token::Caret,
            ('~', _) => Token::Tilde,
            ('(', _) => Token::LParen,
            (')', _) => Token::RParen,
            _ => return Err(expression_error(format!("invalid character: {ch}"))),
        };
        tokens.push(token);
        index += 1;
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn take(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn parse_or(&mut self) -> Result<u64> {
        let mut value = self.parse_xor()?;
        while matches!(self.peek(), Some(Token::Pipe)) {
            self.pos += 1;
            value |= self.parse_xor()?;
        }
        Ok(value)
    }

    fn parse_xor(&mut self) -> Result<u64> {
        let mut value = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Caret)) {
            self.pos += 1;
            value ^= self.parse_and()?;
        }
        Ok(value)
    }

    fn parse_and(&mut self) -> Result<u64> {
        let mut value = self.parse_shift()?;
        while matches!(self.peek(), Some(Token::Amp)) {
            self.pos += 1;
            value &= self.parse_shift()?;
        }
        Ok(value)
    }

    fn parse_shift(&mut self) -> Result<u64> {
        let mut value = self.parse_add()?;
        while let Some(right) = match self.peek() {
            Some(Token::Shl) => Some(true),
            Some(Token::Shr) => Some(false),
            _ => None,
        } {
            self.pos += 1;
            let amount = self.parse_add()?;
            if amount >= 64 {
                return Err(expression_error("shift amount out of range"));
            }
            value = if right {
                value << amount
            } else {
                value >> amount
            };
        }
        Ok(value)
    }

    fn parse_add(&mut self) -> Result<u64> {
        let mut value = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(Token::Plus) => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    value = value.wrapping_add(rhs);
                }
                Some(Token::Minus) => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    value = value.wrapping_sub(rhs);
                }
                _ => return Ok(value),
            }
        }
    }

    fn parse_mul(&mut self) -> Result<u64> {
        let mut value = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => '*',
                Some(Token::Slash) => '/',
                Some(Token::Percent) => '%',
                _ => return Ok(value),
            };
            self.pos += 1;
            let rhs = self.parse_unary()?;
            value = match op {
                '*' => value.wrapping_mul(rhs),
                '/' => {
                    if rhs == 0 {
                        return Err(expression_error("division by zero"));
                    }
                    value / rhs
                }
                _ => {
                    if rhs == 0 {
                        return Err(expression_error("division by zero"));
                    }
                    value % rhs
                }
            };
        }
    }

    fn parse_unary(&mut self) -> Result<u64> {
        match self.take() {
            Some(Token::Minus) => Ok(0u64.wrapping_sub(self.parse_unary()?)),
            Some(Token::Tilde) => Ok(!self.parse_unary()?),
            Some(Token::Plus) => self.parse_unary(),
            Some(Token::LParen) => {
                let value = self.parse_or()?;
                match self.take() {
                    Some(Token::RParen) => Ok(value),
                    _ => Err(expression_error("missing closing parenthesis")),
                }
            }
            Some(Token::Number(value)) => Ok(value),
            Some(other) => Err(expression_error(format!(
                "unexpected token: {}",
                other.label()
            ))),
            None => Err(expression_error("unexpected end of expression")),
        }
    }
}

fn evaluate(expr: &str) -> Result<u64> {
    let tokens = tokenize(expr)?;
    if tokens.is_empty() {
        return Err(expression_error("empty expression"));
    }
    let mut parser = Parser { tokens, pos: 0 };
    let value = parser.parse_or()?;
    if let Some(token) = parser.peek() {
        return Err(expression_error(format!(
            "unexpected token: {}",
            token.label()
        )));
    }
    Ok(value)
}

pub fn eval_calculator(expr: &str) -> Result<u64> {
    evaluate(expr)
}

pub fn calculator_lines(value: u64) -> Vec<String> {
    let bytes: Vec<String> = value
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    vec![
        format!("hex:    0x{value:x}"),
        format!("dec:    {value}"),
        format!("signed: {}", value as i64),
        format!("binary: 0b{value:b}"),
        format!("octal:  0o{value:o}"),
        format!("bytes:  {}", bytes.join(" ")),
    ]
}

pub fn format_calculator(expr: &str) -> Result<Vec<String>> {
    Ok(calculator_lines(eval_calculator(expr)?))
}

#[cfg(test)]
mod tests {
    use super::{calculator_lines, eval_calculator, format_calculator};

    #[test]
    fn evaluates_decimal_and_hex_literals() {
        assert_eq!(eval_calculator("255").unwrap(), 255);
        assert_eq!(eval_calculator("0xFF").unwrap(), 255);
        assert_eq!(eval_calculator("0x140001000 - 0x140000000").unwrap(), 0x1000);
    }

    #[test]
    fn evaluates_arithmetic_and_precedence() {
        assert_eq!(eval_calculator("2 + 3 * 4").unwrap(), 14);
        assert_eq!(eval_calculator("(2 + 3) * 4").unwrap(), 20);
        assert_eq!(eval_calculator("0x10 / 4").unwrap(), 4);
        assert_eq!(eval_calculator("10 % 3").unwrap(), 1);
    }

    #[test]
    fn evaluates_bitwise_and_shifts() {
        assert_eq!(eval_calculator("0xF0 & 0x0F").unwrap(), 0);
        assert_eq!(eval_calculator("0xF0 | 0x0F").unwrap(), 0xFF);
        assert_eq!(eval_calculator("~0").unwrap(), u64::MAX);
        assert_eq!(eval_calculator("1 << 8").unwrap(), 0x100);
        assert_eq!(eval_calculator("0x100 >> 4").unwrap(), 0x10);
        assert_eq!(eval_calculator("0b1010 + 0o10").unwrap(), 18);
    }

    #[test]
    fn handles_unary_minus_with_two_complement() {
        assert_eq!(eval_calculator("-1").unwrap(), u64::MAX);
        assert_eq!(eval_calculator("5 - -5").unwrap(), 10);
    }

    #[test]
    fn rejects_invalid_expressions() {
        assert!(eval_calculator("").is_err());
        assert!(eval_calculator("1 / 0").is_err());
        assert!(eval_calculator("1 % 0").is_err());
        assert!(eval_calculator("(1 + 2").is_err());
        assert!(eval_calculator("1 +").is_err());
        assert!(eval_calculator("1 << 64").is_err());
        assert!(eval_calculator("zzz").is_err());
        assert_eq!(eval_calculator("18446744073709551615 + 1").unwrap(), 0);
    }

    #[test]
    fn formats_all_bases_and_bytes() {
        let lines = format_calculator("0x1234").unwrap();
        assert!(lines.iter().any(|l| l == "hex:    0x1234"));
        assert!(lines.iter().any(|l| l == "dec:    4660"));
        assert!(lines.iter().any(|l| l == "binary: 0b1001000110100"));
        assert!(lines.iter().any(|l| l == "bytes:  34 12 00 00 00 00 00 00"));
        assert_eq!(calculator_lines(u64::MAX).len(), 6);
    }
}
