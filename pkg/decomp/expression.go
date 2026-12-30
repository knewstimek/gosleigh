package decomp

import (
	"fmt"
	"strings"

	"github.com/knewstimek/gosleigh/pkg/pcode"
)

var operators = map[pcode.OpCode]string{
	pcode.CPUI_INT_ADD: "+", pcode.CPUI_INT_SUB: "-", pcode.CPUI_INT_MULT: "*",
	pcode.CPUI_INT_XOR: "^", pcode.CPUI_INT_AND: "&", pcode.CPUI_INT_OR: "|",
	pcode.CPUI_INT_LEFT: "<<", pcode.CPUI_INT_RIGHT: ">>u", pcode.CPUI_INT_SRIGHT: ">>s",
	pcode.CPUI_INT_EQUAL: "==", pcode.CPUI_INT_NOTEQUAL: "!=",
	pcode.CPUI_INT_LESS: "<u", pcode.CPUI_INT_LESSEQUAL: "<=u", pcode.CPUI_INT_SLESS: "<s", pcode.CPUI_INT_SLESSEQUAL: "<=s",
}

func expression(regs map[string]string, v *pcode.Varnode) string {
	budget := 24
	var expand func(*pcode.Varnode, int) string
	expand = func(n *pcode.Varnode, depth int) string {
		if !hasID(n) || n.Def() == nil || depth == 0 || budget <= 0 {
			return value(regs, n)
		}
		op := n.Def()
		if op.IsDead() || op.IsCall() || op.Code() == pcode.CPUI_INDIRECT {
			return value(regs, n)
		}
		budget--
		if op.Code() == pcode.CPUI_SUBPIECE && op.NumInput() == 2 && op.Input(1) != nil && op.Input(1).IsConstant() && op.Input(1).Offset() == 0 {
			if full := op.Input(0); full != nil && full.Def() != nil {
				parent := full.Def()
				var low *pcode.Varnode
				switch parent.Code() {
				case pcode.CPUI_PIECE:
					low = parent.Input(1)
				case pcode.CPUI_INT_ZEXT, pcode.CPUI_INT_SEXT:
					low = parent.Input(0)
				}
				if low != nil && low.Size() == n.Size() {
					return expand(low, depth-1)
				}
			}
		}
		if c, ok := op.ConstantOutput(); ok {
			return fmt.Sprintf("%#x:%d", c, n.Size())
		}
		if op.Code() == pcode.CPUI_COPY && op.NumInput() == 1 {
			return expand(op.Input(0), depth-1)
		}
		if symbol := operators[op.Code()]; symbol != "" && op.NumInput() == 2 {
			a, b := op.Input(0), op.Input(1)
			if a != nil && b != nil && a.Size() == n.Size() && b.Size() == n.Size() {
				if a == b && (symbol == "^" || symbol == "-") {
					return fmt.Sprintf("0x0:%d", n.Size())
				}
				if b.IsConstant() {
					k := b.Offset()
					if k == 0 && (symbol == "+" || symbol == "-" || symbol == "|" || symbol == "^") || k == 1 && symbol == "*" {
						return expand(a, depth-1)
					}
				}
			}
			left := expand(a, depth-1)
			right := expand(b, depth-1)
			return "(" + left + " " + symbol + " " + right + ")"
		}
		var args []string
		for i := 0; i < op.NumInput(); i++ {
			if i >= 6 {
				args = append(args, "...")
				break
			}
			if op.Code() == pcode.CPUI_MULTIEQUAL {
				args = append(args, value(regs, op.Input(i)))
			} else {
				args = append(args, expand(op.Input(i), depth-1))
			}
		}
		return fmt.Sprintf("%s:%d(%s)", op.Code(), n.Size(), strings.Join(args, ", "))
	}
	return expand(v, 6)
}
