import {Alphabet} from "../lib/Polybius.ts";

const A = new Alphabet(65, 26, [], [])
const a = new Alphabet(97, 26, [], []);
const n = new Alphabet(48, 10, [], []);
const specialChars = ["_", "-"]
export const encodingAlphabet = new Alphabet().concat(A).concat(a).concat(n).concat(specialChars)
